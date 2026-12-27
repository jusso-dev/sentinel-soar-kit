using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Soar.Replay;

/// <summary>
/// Posts a Sentinel incident trigger payload to a local responder, as the thin Logic App would.
/// Separated from <c>Program.cs</c> so the full CLI and HTTP safety checks are directly unit-testable.
/// </summary>
internal static class ReplayApp
{
    internal const long MaxFixtureBytes = 4 * 1024 * 1024;
    internal static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    internal const string Usage = """
        usage: soar-replay <fixture.json> <playbookType> [baseUrl]
        playbook types: respond-user, respond-device, respond-email, respond-ioc, respond-inbox-rule, respond-oauth-consent, notify, respond-playbooks, respond-undo
        """;

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        Func<string, string?>? getEnv = null,
        Func<HttpMessageHandler>? createHandler = null,
        TimeSpan? timeout = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;

        if (args.Length == 1 && args[0] is "--help" or "-h" or "help")
        {
            await output.WriteLineAsync(Usage);
            return 0;
        }

        if (args.Length is < 2 or > 3)
        {
            await error.WriteLineAsync(Usage);
            return 2;
        }

        var (path, playbook) = (args[0], args[1]);
        if (!IsValidPlaybookSegment(playbook))
        {
            await error.WriteLineAsync($"Invalid playbook type \"{playbook}\". Use lower-case letters, digits and hyphens.");
            await error.WriteLineAsync(Usage);
            return 2;
        }

        var rawUrl = args.Length == 3
            ? args[2]
            : FirstNonEmpty(
                getEnv("services__responder__http__0"),
                getEnv("services__responder__https__0"))
              ?? "http://localhost:7071";

        if (!TryParseLoopbackBaseUrl(rawUrl, out var baseUrl))
        {
            await error.WriteLineAsync("Refusing to post to an invalid or non-local responder URL. Deployed responders are private and need an Entra token.");
            return 2;
        }

        if (string.IsNullOrWhiteSpace(path) || path.Contains('\0', StringComparison.Ordinal))
        {
            await error.WriteLineAsync($"Invalid fixture path: {path}");
            return 2;
        }

        FileInfo fixture;
        try
        {
            fixture = new FileInfo(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            await error.WriteLineAsync($"Invalid fixture path \"{path}\": {ex.Message}");
            return 2;
        }

        if (!fixture.Exists)
        {
            await error.WriteLineAsync($"Fixture file not found: {path}");
            return 2;
        }

        if (fixture.Length > MaxFixtureBytes)
        {
            await error.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Fixture file is {fixture.Length} bytes, which exceeds the {MaxFixtureBytes} byte limit."));
            return 2;
        }

        string body;
        try
        {
            body = await File.ReadAllTextAsync(fixture.FullName, Encoding.UTF8);
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 64 });
        }
        catch (JsonException ex)
        {
            await error.WriteLineAsync($"Fixture file isn't valid JSON: {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await error.WriteLineAsync($"Couldn't read fixture file \"{path}\": {ex.Message}");
            return 2;
        }

        using var handler = createHandler?.Invoke() ?? new SocketsHttpHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler, disposeHandler: false)
        {
            BaseAddress = baseUrl,
            Timeout = timeout ?? DefaultTimeout,
        };
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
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

        using (response)
        {
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"{(int)response.StatusCode} {response.StatusCode}"));
            await output.WriteLineAsync(await response.Content.ReadAsStringAsync());
            return response.IsSuccessStatusCode ? 0 : 1;
        }
    }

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
}
