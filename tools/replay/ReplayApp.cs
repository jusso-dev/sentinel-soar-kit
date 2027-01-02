using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Soar.Replay;

/// <summary>
/// Posts a Sentinel incident trigger payload to a local responder, as the thin Logic App would,
/// and lets analysts list or inspect local incident fixtures without needing a running host.
/// Separated from <c>Program.cs</c> so the full CLI and HTTP safety checks are directly unit-testable.
/// </summary>
internal static class ReplayApp
{
    internal const long MaxFixtureBytes = 4 * 1024 * 1024;
    internal const int MinTimeoutSeconds = 1;
    internal const int MaxTimeoutSeconds = 600;
    internal static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan DefaultWaitTimeout = TimeSpan.FromSeconds(60);
    internal static readonly TimeSpan DefaultPollInterval = TimeSpan.FromMilliseconds(500);

    private static readonly JsonSerializerOptions PrettyJson = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NewLine = "\n",
    };

    internal const string Usage = """
        usage: soar-replay <fixture> <playbookType> [baseUrl] [--wait] [--timeout <seconds>] [--fixtures <folder>]
               soar-replay list [--fixtures <folder>] [--json]
               soar-replay inspect <fixture> [--fixtures <folder>] [--json]

        <fixture> can be a JSON file path or a sample name from tests/fixtures/incidents (e.g. identity-high).
        playbook types: respond-user, respond-device, respond-email, respond-ioc, respond-inbox-rule, respond-oauth-consent, notify, respond-playbooks, respond-undo
        """;

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        Func<string, string?>? getEnv = null,
        Func<HttpMessageHandler>? createHandler = null,
        TimeSpan? timeout = null,
        string? currentDirectory = null,
        TimeSpan? pollInterval = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;
        var cwd = currentDirectory ?? Directory.GetCurrentDirectory();

        if (args.Length == 1 && args[0] is "--help" or "-h" or "help")
        {
            await output.WriteLineAsync(Usage);
            return 0;
        }

        if (args.Length == 0)
        {
            await error.WriteLineAsync(Usage);
            return 2;
        }

        if (args[0] is "list" or "--list")
        {
            return await RunListAsync(args[1..], cwd, output, error);
        }

        if (args[0] is "inspect" or "--inspect")
        {
            return await RunInspectAsync(args[1..], cwd, output, error);
        }

        return await RunReplayAsync(args, cwd, output, error, getEnv, createHandler, timeout, pollInterval ?? DefaultPollInterval);
    }

    private static async Task<int> RunListAsync(string[] args, string cwd, TextWriter output, TextWriter error)
    {
        var asJson = false;
        string? fixturesArg = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--json":
                    asJson = true;
                    break;
                case "--fixtures":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        await error.WriteLineAsync("--fixtures needs a folder path.");
                        return 2;
                    }

                    fixturesArg = args[++i];
                    break;
                default:
                    await error.WriteLineAsync($"Unknown option for list: {args[i]}");
                    await error.WriteLineAsync(Usage);
                    return 2;
            }
        }

        if (!TryResolveFixturesDirectory(fixturesArg, cwd, out var dir, out var dirError))
        {
            await error.WriteLineAsync(dirError);
            return 2;
        }

        var files = Directory.EnumerateFiles(dir!.FullName, "*.json", SearchOption.TopDirectoryOnly)
            .OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase)
            .ToList();

        var summaries = new List<FixtureSummary>();
        foreach (var filePath in files)
        {
            var info = new FileInfo(filePath);
            if (IsSymlink(info) || info.Length > MaxFixtureBytes)
            {
                continue;
            }

            try
            {
                var json = await File.ReadAllTextAsync(info.FullName, Encoding.UTF8);
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
                summaries.Add(SummarizeFixture(Path.GetFileNameWithoutExtension(info.Name), info.FullName, doc.RootElement));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                // Skip unreadable or non-JSON files when listing a folder.
            }
        }

        if (asJson)
        {
            var arr = new JsonArray([.. summaries.Select(ToJsonNode)]);
            var payload = new JsonObject
            {
                ["folder"] = dir.FullName,
                ["fixtures"] = arr,
            };
            await output.WriteLineAsync(payload.ToJsonString(PrettyJson));
            return 0;
        }

        var displayDir = Path.GetRelativePath(cwd, dir.FullName).Replace('\\', '/');
        if (displayDir.StartsWith("..", StringComparison.Ordinal))
        {
            displayDir = dir.FullName;
        }

        await output.WriteLineAsync($"Sample incidents ({displayDir}):");
        if (summaries.Count == 0)
        {
            await output.WriteLineAsync("  (none found)");
            return 0;
        }

        var width = Math.Max(16, summaries.Max(s => s.Name.Length) + 2);
        foreach (var s in summaries)
        {
            var sev = (s.Severity.Length > 0 ? s.Severity : "?").PadRight(14);
            var counts = FormatEntityCounts(s);
            var countPart = counts.Length > 0 ? $" [{counts}]" : "";
            await output.WriteLineAsync($"  {s.Name.PadRight(width)}{sev}{s.Title}{countPart}");
        }

        await output.WriteLineAsync();
        await output.WriteLineAsync("Tip: run \"soar-replay inspect <name>\" or \"soar-replay <name> respond-playbooks --wait\".");
        return 0;
    }

    private static async Task<int> RunInspectAsync(string[] args, string cwd, TextWriter output, TextWriter error)
    {
        var asJson = false;
        string? fixturesArg = null;
        string? fixtureArg = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--json":
                    asJson = true;
                    break;
                case "--fixtures":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        await error.WriteLineAsync("--fixtures needs a folder path.");
                        return 2;
                    }

                    fixturesArg = args[++i];
                    break;
                default:
                    if (args[i].StartsWith('-'))
                    {
                        await error.WriteLineAsync($"Unknown option for inspect: {args[i]}");
                        await error.WriteLineAsync(Usage);
                        return 2;
                    }

                    if (fixtureArg is not null)
                    {
                        await error.WriteLineAsync(Usage);
                        return 2;
                    }

                    fixtureArg = args[i];
                    break;
            }
        }

        if (fixtureArg is null)
        {
            await error.WriteLineAsync(Usage);
            return 2;
        }

        var loaded = await LoadFixtureAsync(fixtureArg, fixturesArg, cwd, error);
        if (loaded is null)
        {
            return 2;
        }

        using var doc = JsonDocument.Parse(loaded.Value.Body, new JsonDocumentOptions { MaxDepth = 64 });
        var name = Path.GetFileNameWithoutExtension(loaded.Value.File.Name);
        var summary = SummarizeFixture(name, loaded.Value.File.FullName, doc.RootElement);

        if (asJson)
        {
            await output.WriteLineAsync(ToJsonNode(summary).ToJsonString(PrettyJson));
            return 0;
        }

        await output.WriteLineAsync($"Fixture:  {summary.Name} ({summary.Path})");
        await output.WriteLineAsync($"Title:    {summary.Title}");
        await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
            $"Incident: {(summary.IncidentNumber is { } num ? $"#{num}" : "(no number)")} | Severity: {(summary.Severity.Length > 0 ? summary.Severity : "unknown")} | Status: {(summary.Status.Length > 0 ? summary.Status : "unknown")}"));
        if (summary.Labels.Count > 0)
        {
            await output.WriteLineAsync($"Labels:   {string.Join(", ", summary.Labels)}");
        }

        if (summary.Products.Count > 0)
        {
            await output.WriteLineAsync($"Products: {string.Join(", ", summary.Products)}");
        }

        if (summary.Alerts.Count > 0)
        {
            await output.WriteLineAsync($"Alerts ({summary.Alerts.Count}):");
            foreach (var alert in summary.Alerts)
            {
                var detail = string.Join(", ", new[] { alert.Severity, alert.Product, alert.Tactics.Count > 0 ? string.Join("/", alert.Tactics) : null }.Where(x => !string.IsNullOrWhiteSpace(x)));
                await output.WriteLineAsync($"  - {alert.Name}{(detail.Length > 0 ? $" ({detail})" : "")}");
            }
        }

        if (summary.Entities.Count > 0)
        {
            await output.WriteLineAsync($"Entities ({summary.Entities.Count}):");
            foreach (var entity in summary.Entities)
            {
                await output.WriteLineAsync($"  - [{entity.Kind}] {entity.Summary}");
            }
        }
        else
        {
            await output.WriteLineAsync("Entities: none");
        }

        await output.WriteLineAsync($"Try with: {string.Join(", ", summary.SuggestedPlaybooks)}");
        await output.WriteLineAsync($"Example:  soar-replay {summary.Name} {summary.SuggestedPlaybooks[0]} --wait");
        return 0;
    }

    private static async Task<int> RunReplayAsync(
        string[] args,
        string cwd,
        TextWriter output,
        TextWriter error,
        Func<string, string?> getEnv,
        Func<HttpMessageHandler>? createHandler,
        TimeSpan? timeout,
        TimeSpan pollInterval)
    {
        var positional = new List<string>();
        var wait = false;
        int? timeoutSeconds = null;
        string? fixturesArg = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--wait":
                    wait = true;
                    break;
                case "--timeout":
                    if (i + 1 >= args.Length || !int.TryParse(args[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var secs) || secs < MinTimeoutSeconds || secs > MaxTimeoutSeconds)
                    {
                        await error.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"--timeout must be a whole number of seconds between {MinTimeoutSeconds} and {MaxTimeoutSeconds}."));
                        return 2;
                    }

                    timeoutSeconds = secs;
                    i++;
                    break;
                case "--fixtures":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        await error.WriteLineAsync("--fixtures needs a folder path.");
                        return 2;
                    }

                    fixturesArg = args[++i];
                    break;
                default:
                    if (args[i].StartsWith("--", StringComparison.Ordinal))
                    {
                        await error.WriteLineAsync($"Unknown option: {args[i]}");
                        await error.WriteLineAsync(Usage);
                        return 2;
                    }

                    positional.Add(args[i]);
                    break;
            }
        }

        if (positional.Count is < 2 or > 3)
        {
            await error.WriteLineAsync(Usage);
            return 2;
        }

        var (path, playbook) = (positional[0], positional[1]);
        if (!IsValidPlaybookSegment(playbook))
        {
            await error.WriteLineAsync($"Invalid playbook type \"{playbook}\". Use lower-case letters, digits and hyphens.");
            await error.WriteLineAsync(Usage);
            return 2;
        }

        var rawUrl = positional.Count == 3
            ? positional[2]
            : FirstNonEmpty(
                getEnv("services__responder__http__0"),
                getEnv("services__responder__https__0"))
              ?? "http://localhost:7071";

        if (!TryParseLoopbackBaseUrl(rawUrl, out var baseUrl))
        {
            await error.WriteLineAsync("Refusing to post to an invalid or non-local responder URL. Deployed responders are private and need an Entra token.");
            return 2;
        }

        var loaded = await LoadFixtureAsync(path, fixturesArg, cwd, error);
        if (loaded is null)
        {
            return 2;
        }

        var requestTimeout = timeoutSeconds is { } s ? TimeSpan.FromSeconds(s) : timeout ?? DefaultTimeout;
        using var handler = createHandler?.Invoke() ?? new SocketsHttpHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler, disposeHandler: false)
        {
            BaseAddress = baseUrl,
            Timeout = requestTimeout,
        };
        using var content = new StringContent(loaded.Value.Body, Encoding.UTF8, "application/json");
        HttpResponseMessage response;
        try
        {
            response = await http.PostAsync(new Uri($"api/incidents/{Uri.EscapeDataString(playbook)}", UriKind.Relative), content);
        }
        catch (TaskCanceledException)
        {
            await error.WriteLineAsync($"Timed out posting to {baseUrl}. Is the local responder running?");
            return 1;
        }
        catch (HttpRequestException ex)
        {
            await error.WriteLineAsync($"Couldn't reach {baseUrl}: {ex.Message}");
            return 1;
        }

        string responseBody;
        bool isSuccess;
        using (response)
        {
            isSuccess = response.IsSuccessStatusCode;
            responseBody = await response.Content.ReadAsStringAsync();
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"{(int)response.StatusCode} {response.StatusCode}"));
            await output.WriteLineAsync(FormatBody(responseBody));
        }

        if (!isSuccess || !wait)
        {
            return isSuccess ? 0 : 1;
        }

        var waitTimeout = timeoutSeconds is { } ws ? TimeSpan.FromSeconds(ws) : timeout ?? DefaultWaitTimeout;
        return await WaitForCompletionAsync(http, baseUrl!, responseBody, waitTimeout, pollInterval, output, error);
    }

    private static async Task<int> WaitForCompletionAsync(
        HttpClient http,
        Uri baseUrl,
        string initialBody,
        TimeSpan waitTimeout,
        TimeSpan pollInterval,
        TextWriter output,
        TextWriter error)
    {
        if (!TryExtractStringProperty(initialBody, "statusQueryGetUri", out var rawStatusUri) || string.IsNullOrWhiteSpace(rawStatusUri))
        {
            await error.WriteLineAsync("The responder response did not include statusQueryGetUri, so --wait cannot poll it.");
            return 1;
        }

        if (!TryParseSameOriginLoopbackStatusUrl(rawStatusUri, baseUrl, out var statusUri))
        {
            await error.WriteLineAsync("Refusing to poll a non-local or cross-origin statusQueryGetUri.");
            return 1;
        }

        var deadline = DateTimeOffset.UtcNow + waitTimeout;
        string? lastStatus = null;
        while (true)
        {
            var remaining = deadline - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                await error.WriteLineAsync($"Timed out waiting for orchestration to complete (last status: {lastStatus ?? "unknown"}).");
                return 1;
            }

            using var cts = new CancellationTokenSource(remaining);
            HttpResponseMessage statusResponse;
            try
            {
                statusResponse = await http.GetAsync(statusUri!, cts.Token);
            }
            catch (OperationCanceledException)
            {
                await error.WriteLineAsync($"Timed out waiting for orchestration to complete (last status: {lastStatus ?? "unknown"}).");
                return 1;
            }
            catch (HttpRequestException ex)
            {
                await error.WriteLineAsync($"Couldn't poll status endpoint: {ex.Message}");
                return 1;
            }

            string statusBody;
            using (statusResponse)
            {
                statusBody = await statusResponse.Content.ReadAsStringAsync();
                if (!statusResponse.IsSuccessStatusCode)
                {
                    await error.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Status poll returned {(int)statusResponse.StatusCode} {statusResponse.StatusCode}."));
                    return 1;
                }
            }

            if (TryExtractStatus(statusBody, out var runtimeStatus, out var outputNode))
            {
                if (!string.Equals(runtimeStatus, lastStatus, StringComparison.Ordinal))
                {
                    await output.WriteLineAsync($"Status: {runtimeStatus}");
                    lastStatus = runtimeStatus;
                }

                if (runtimeStatus is "Completed" or "Failed" or "Terminated" or "Canceled")
                {
                    if (outputNode is not null)
                    {
                        await output.WriteLineAsync(outputNode.ToJsonString(PrettyJson));
                    }

                    return string.Equals(runtimeStatus, "Completed", StringComparison.Ordinal) ? 0 : 1;
                }
            }

            var delay = pollInterval < remaining ? pollInterval : remaining;
            if (delay > TimeSpan.Zero)
            {
                await Task.Delay(delay);
            }
        }
    }

    private static async Task<(FileInfo File, string Body)?> LoadFixtureAsync(string path, string? fixturesArg, string cwd, TextWriter error)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('\0', StringComparison.Ordinal))
        {
            await error.WriteLineAsync($"Invalid fixture path: {path}");
            return null;
        }

        FileInfo? fixture = null;
        try
        {
            var direct = new FileInfo(Path.IsPathRooted(path) ? path : Path.Combine(cwd, path));
            if (direct.Exists || IsSymlink(direct))
            {
                fixture = direct;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            await error.WriteLineAsync($"Invalid fixture path \"{path}\": {ex.Message}");
            return null;
        }

        if (fixture is null && IsSafeSampleName(path))
        {
            if (TryResolveFixturesDirectory(fixturesArg, cwd, out var fixturesDir, out var fixturesError))
            {
                var fileName = path.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? path : path + ".json";
                var candidate = new FileInfo(Path.Combine(fixturesDir!.FullName, fileName));
                if (candidate.Exists || IsSymlink(candidate))
                {
                    fixture = candidate;
                }
            }
            else if (fixturesArg is not null)
            {
                await error.WriteLineAsync(fixturesError);
                return null;
            }
        }

        if (fixture is null || (!fixture.Exists && !IsSymlink(fixture)))
        {
            var hint = TryResolveFixturesDirectory(fixturesArg, cwd, out _, out _)
                ? " (run \"soar-replay list\" to see available samples)"
                : "";
            await error.WriteLineAsync($"Fixture file not found: {path}{hint}");
            return null;
        }

        if (IsSymlink(fixture))
        {
            await error.WriteLineAsync($"Symlinks aren't allowed for fixture files: {path}");
            return null;
        }

        if (fixture.Length > MaxFixtureBytes)
        {
            await error.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Fixture file is {fixture.Length} bytes, which exceeds the {MaxFixtureBytes} byte limit."));
            return null;
        }

        try
        {
            var body = await File.ReadAllTextAsync(fixture.FullName, Encoding.UTF8);
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 64 });
            return (fixture, body);
        }
        catch (JsonException ex)
        {
            await error.WriteLineAsync($"Fixture file isn't valid JSON: {ex.Message}");
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await error.WriteLineAsync($"Couldn't read fixture file \"{path}\": {ex.Message}");
            return null;
        }
    }

    private static bool TryResolveFixturesDirectory(string? explicitFolder, string cwd, out DirectoryInfo? directory, out string error)
    {
        directory = null;
        error = "";
        if (explicitFolder is not null)
        {
            if (string.IsNullOrWhiteSpace(explicitFolder) || explicitFolder.Contains('\0', StringComparison.Ordinal))
            {
                error = $"Invalid fixtures folder: {explicitFolder}";
                return false;
            }

            try
            {
                var info = new DirectoryInfo(Path.IsPathRooted(explicitFolder) ? explicitFolder : Path.Combine(cwd, explicitFolder));
                if (!info.Exists)
                {
                    error = $"Fixtures folder not found: {explicitFolder}";
                    return false;
                }

                if (IsSymlink(info))
                {
                    error = $"Symlinks aren't allowed for fixtures folders: {explicitFolder}";
                    return false;
                }

                directory = info;
                return true;
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                error = $"Invalid fixtures folder \"{explicitFolder}\": {ex.Message}";
                return false;
            }
        }

        var cursor = new DirectoryInfo(cwd);
        while (cursor is not null)
        {
            var candidate = new DirectoryInfo(Path.Combine(cursor.FullName, "tests", "fixtures", "incidents"));
            if (candidate.Exists && !IsSymlink(candidate))
            {
                directory = candidate;
                return true;
            }

            cursor = cursor.Parent;
        }

        error = "Couldn't find tests/fixtures/incidents. Pass --fixtures <folder> or run from inside the repository.";
        return false;
    }

    private static bool IsSymlink(FileSystemInfo info) =>
        info.LinkTarget is not null || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0);

    private static bool IsSafeSampleName(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 100
            || value.Contains('/', StringComparison.Ordinal) || value.Contains('\\', StringComparison.Ordinal)
            || value.Contains("..", StringComparison.Ordinal)
            || !char.IsAsciiLetterOrDigit(value[0]))
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static string FormatBody(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return body;
        }

        try
        {
            var node = JsonNode.Parse(body);
            return node is null ? body : node.ToJsonString(PrettyJson);
        }
        catch (JsonException)
        {
            return body;
        }
    }

    private static bool TryExtractStringProperty(string json, string propertyName, out string? value)
    {
        value = null;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty(propertyName, out var prop)
                && prop.ValueKind == JsonValueKind.String)
            {
                value = prop.GetString();
                return true;
            }
        }
        catch (JsonException)
        {
        }

        return false;
    }

    private static bool TryExtractStatus(string json, out string runtimeStatus, out JsonNode? outputNode)
    {
        runtimeStatus = "";
        outputNode = null;
        try
        {
            var node = JsonNode.Parse(json) as JsonObject;
            if (node?["runtimeStatus"] is JsonValue v && v.TryGetValue<string>(out var status))
            {
                runtimeStatus = status;
                outputNode = node["output"];
                return true;
            }
        }
        catch (JsonException)
        {
        }

        return false;
    }

    private sealed record AlertSummary(string Name, string? Severity, string? Product, IReadOnlyList<string> Tactics);

    private sealed record EntitySummary(string Kind, string Summary);

    private sealed record FixtureSummary(
        string Name,
        string Path,
        int? IncidentNumber,
        string Title,
        string Severity,
        string Status,
        IReadOnlyList<string> Labels,
        IReadOnlyList<string> Products,
        IReadOnlyList<AlertSummary> Alerts,
        IReadOnlyList<EntitySummary> Entities,
        IReadOnlyList<string> SuggestedPlaybooks);

    private static FixtureSummary SummarizeFixture(string name, string path, JsonElement root)
    {
        var props = root;
        if (root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("object", out var obj) && obj.ValueKind == JsonValueKind.Object
            && obj.TryGetProperty("properties", out var objProps) && objProps.ValueKind == JsonValueKind.Object)
        {
            props = objProps;
        }
        else if (root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("properties", out var directProps) && directProps.ValueKind == JsonValueKind.Object)
        {
            props = directProps;
        }

        var title = GetString(props, "title") ?? "(no title)";
        var severity = GetString(props, "severity") ?? "";
        var status = GetString(props, "status") ?? "";
        int? number = props.ValueKind == JsonValueKind.Object && props.TryGetProperty("incidentNumber", out var numProp) && numProp.TryGetInt32(out var n) ? n : null;

        var labels = new List<string>();
        if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty("labels", out var lbls) && lbls.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in lbls.EnumerateArray())
            {
                var label = item.ValueKind == JsonValueKind.String ? item.GetString() : GetString(item, "labelName");
                if (!string.IsNullOrWhiteSpace(label))
                {
                    labels.Add(label);
                }
            }
        }

        var products = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (props.ValueKind == JsonValueKind.Object
            && props.TryGetProperty("additionalData", out var add) && add.ValueKind == JsonValueKind.Object
            && add.TryGetProperty("alertProductNames", out var prodArr) && prodArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var p in prodArr.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String))
            {
                if (!string.IsNullOrWhiteSpace(p.GetString()))
                {
                    products.Add(p.GetString()!);
                }
            }
        }

        var alerts = new List<AlertSummary>();
        if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty("alerts", out var alertArr) && alertArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var a in alertArr.EnumerateArray())
            {
                var ap = a.ValueKind == JsonValueKind.Object && a.TryGetProperty("properties", out var p) && p.ValueKind == JsonValueKind.Object ? p : a;
                var alertName = GetString(ap, "alertDisplayName") ?? GetString(ap, "friendlyName") ?? "(unnamed alert)";
                var alertSev = GetString(ap, "severity");
                var alertProd = GetString(ap, "productName");
                if (!string.IsNullOrWhiteSpace(alertProd))
                {
                    products.Add(alertProd);
                }

                var tactics = new List<string>();
                if (ap.ValueKind == JsonValueKind.Object && ap.TryGetProperty("tactics", out var tacArr) && tacArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var t in tacArr.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String))
                    {
                        if (!string.IsNullOrWhiteSpace(t.GetString()))
                        {
                            tactics.Add(t.GetString()!);
                        }
                    }
                }

                alerts.Add(new(alertName, alertSev, alertProd, tactics));
            }
        }

        var entities = new List<EntitySummary>();
        if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty("relatedEntities", out var entArr) && entArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in entArr.EnumerateArray())
            {
                var kind = GetString(e, "kind") ?? "Entity";
                var ep = e.ValueKind == JsonValueKind.Object && e.TryGetProperty("properties", out var p) && p.ValueKind == JsonValueKind.Object ? p : e;
                entities.Add(new(kind, DescribeEntity(kind, ep)));
            }
        }

        var suggested = SuggestPlaybooks(title, alerts, entities);
        return new(name, path, number, title, severity, status, labels, [.. products.Order(StringComparer.OrdinalIgnoreCase)], alerts, entities, suggested);
    }

    private static string DescribeEntity(string kind, JsonElement ep)
    {
        switch (kind.ToUpperInvariant())
        {
            case "ACCOUNT":
                var acct = GetString(ep, "accountName");
                var suffix = GetString(ep, "upnSuffix");
                var upn = GetString(ep, "userPrincipalName") ?? (acct is not null && suffix is not null ? $"{acct}@{suffix}" : acct);
                var aad = GetString(ep, "aadUserId");
                return upn is not null && aad is not null ? $"{upn} ({aad})" : upn ?? aad ?? "(account)";
            case "HOST":
                var host = GetString(ep, "hostName") ?? GetString(ep, "friendlyName");
                var domain = GetString(ep, "dnsDomain");
                var fqdn = host is not null && domain is not null && !host.Contains('.', StringComparison.Ordinal) ? $"{host}.{domain}" : host;
                var mdatp = GetString(ep, "additionalData", "MdatpDeviceId") ?? GetString(ep, "mdatpDeviceId");
                return fqdn is not null && mdatp is not null ? $"{fqdn} ({mdatp})" : fqdn ?? mdatp ?? "(host)";
            case "IP":
                return GetString(ep, "address") ?? "(ip)";
            case "URL":
                return GetString(ep, "url") ?? "(url)";
            case "DNS":
            case "DOMAIN":
                return GetString(ep, "domainName") ?? "(domain)";
            case "FILEHASH":
                return $"{GetString(ep, "algorithm") ?? "Hash"}: {GetString(ep, "hashValue") ?? "?"}";
            case "FILE":
                return GetString(ep, "fileName") ?? GetString(ep, "friendlyName") ?? "(file)";
            case "MAILMESSAGE":
                var sender = GetString(ep, "p2Sender") ?? GetString(ep, "p1Sender") ?? "?";
                var recipient = GetString(ep, "recipient") ?? "?";
                var subject = GetString(ep, "subject") ?? "(no subject)";
                return $"\"{subject}\" ({sender} -> {recipient})";
            case "CLOUDAPPLICATION":
                return GetString(ep, "name") ?? GetString(ep, "appId") ?? "(app)";
            default:
                return GetString(ep, "friendlyName") ?? GetString(ep, "name") ?? "(entity)";
        }
    }

    private static List<string> SuggestPlaybooks(string title, List<AlertSummary> alerts, List<EntitySummary> entities)
    {
        var result = new List<string>();
        void Add(string p)
        {
            if (!result.Contains(p, StringComparer.Ordinal))
            {
                result.Add(p);
            }
        }

        var combinedText = title + " " + string.Join(' ', alerts.Select(a => a.Name));
        if (combinedText.Contains("inbox", StringComparison.OrdinalIgnoreCase) || combinedText.Contains("forwarding", StringComparison.OrdinalIgnoreCase))
        {
            Add("respond-inbox-rule");
        }

        if (combinedText.Contains("oauth", StringComparison.OrdinalIgnoreCase) || combinedText.Contains("consent", StringComparison.OrdinalIgnoreCase))
        {
            Add("respond-oauth-consent");
        }

        if (entities.Any(e => e.Kind.Equals("MailMessage", StringComparison.OrdinalIgnoreCase)))
        {
            Add("respond-email");
        }

        if (entities.Any(e => e.Kind.Equals("Host", StringComparison.OrdinalIgnoreCase)))
        {
            Add("respond-device");
        }

        if (entities.Any(e => e.Kind.Equals("Account", StringComparison.OrdinalIgnoreCase)))
        {
            Add("respond-user");
        }

        if (entities.Any(e => e.Kind is "Ip" or "Url" or "FileHash" or "Dns" or "Domain"))
        {
            Add("respond-ioc");
        }

        Add("respond-playbooks");
        Add("notify");
        return result;
    }

    private static string FormatEntityCounts(FixtureSummary s)
    {
        var parts = s.Entities
            .GroupBy(e => e.Kind, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => string.Create(CultureInfo.InvariantCulture, $"{g.Count()} {g.Key}"))
            .ToList();
        return string.Join(", ", parts);
    }

    private static JsonObject ToJsonNode(FixtureSummary s) => new()
    {
        ["name"] = s.Name,
        ["path"] = s.Path,
        ["incidentNumber"] = s.IncidentNumber,
        ["title"] = s.Title,
        ["severity"] = s.Severity,
        ["status"] = s.Status,
        ["labels"] = new JsonArray([.. s.Labels.Select(x => (JsonNode)x)]),
        ["products"] = new JsonArray([.. s.Products.Select(x => (JsonNode)x)]),
        ["alerts"] = new JsonArray([.. s.Alerts.Select(a => (JsonNode)new JsonObject
        {
            ["name"] = a.Name,
            ["severity"] = a.Severity,
            ["product"] = a.Product,
            ["tactics"] = new JsonArray([.. a.Tactics.Select(t => (JsonNode)t)]),
        })]),
        ["entities"] = new JsonArray([.. s.Entities.Select(e => (JsonNode)new JsonObject
        {
            ["kind"] = e.Kind,
            ["summary"] = e.Summary,
        })]),
        ["suggestedPlaybooks"] = new JsonArray([.. s.SuggestedPlaybooks.Select(p => (JsonNode)p)]),
    };

    private static string? GetString(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

    private static string? GetString(JsonElement element, string nested, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(nested, out var obj) && obj.ValueKind == JsonValueKind.Object
            ? GetString(obj, property)
            : null;

    internal static string? FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

    internal static bool IsValidPlaybookSegment(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 50 || !char.IsAsciiLetterLower(value[0]))
        {
            return false;
        }

        for (var i = 1; i < value.Length; i++)
        {
            var c = value[i];
            if (!char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    internal static bool TryParseLoopbackBaseUrl(string? raw, out Uri? baseUrl)
    {
        baseUrl = null;
        if (string.IsNullOrWhiteSpace(raw)
            || !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || !uri.IsLoopback
            || uri.UserInfo.Length > 0
            || uri.Query.Length > 0
            || uri.Fragment.Length > 0)
        {
            return false;
        }

        baseUrl = uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
        return true;
    }

    internal static bool TryParseSameOriginLoopbackStatusUrl(string? raw, Uri baseUrl, out Uri? statusUri)
    {
        statusUri = null;
        if (string.IsNullOrWhiteSpace(raw)
            || !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || !uri.IsLoopback
            || uri.UserInfo.Length > 0
            || uri.Fragment.Length > 0
            || !string.Equals(uri.Scheme, baseUrl.Scheme, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(uri.Host, baseUrl.Host, StringComparison.OrdinalIgnoreCase)
            || uri.Port != baseUrl.Port)
        {
            return false;
        }

        statusUri = uri;
        return true;
    }
}
