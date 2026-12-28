using System.Text.Json;
using System.Text.Json.Nodes;
using Kusto.Language;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>A playbook file: what's in it, and everything wrong with it.</summary>
internal sealed record PlaybookFile(string Path, string Id, string Json, PlaybookDefinition? Playbook, IReadOnlyList<PlaybookIssue> Issues);

internal sealed record ClientFile(string Path, string Name, string TenantId, SoarMode Mode, IReadOnlyDictionary<string, SoarMode> Playbooks, IReadOnlyList<PlaybookFile> Own, IReadOnlyList<PlaybookIssue> Issues, string Json = "");

/// <summary>The playbooks and client settings in a checkout of this repository.</summary>
internal sealed class PlaybookRepo
{
    public const string CatalogFile = "catalog.json";
    public const long MaxFileBytes = 1024 * 1024;

    public required string Root { get; init; }
    public required IReadOnlyList<PlaybookFile> Library { get; init; }
    public required IReadOnlyList<ClientFile> Clients { get; init; }

    public static PlaybookRepo Load(string root)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            throw new CliException("Repository root path is empty. Run this from the repository, or pass --root.");
        }

        try
        {
            root = System.IO.Path.GetFullPath(root);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException($"Invalid repository path \"{root}\": {ex.Message}");
        }

        var playbooksDir = System.IO.Path.Combine(root, "playbooks");
        if (!Directory.Exists(playbooksDir))
        {
            throw new CliException($"No playbooks folder in {root}. Run this from the repository, or pass --root.");
        }

        if (IsSymlink(playbooksDir))
        {
            throw new CliException($"Refusing to read playbooks from symlinked folder {playbooksDir}.");
        }

        var library = ReadFolder(root, playbooksDir);
        var clientsDir = System.IO.Path.Combine(root, "clients");
        var clients = !Directory.Exists(clientsDir) || IsSymlink(clientsDir) ? []
            : Directory.EnumerateDirectories(clientsDir).Order(StringComparer.Ordinal)
                .Where(d => !IsSymlink(d) && Path.Exists(System.IO.Path.Combine(d, "soar.config.json")))
                .Select(d => ReadClient(root, d, library)).ToList();
        return new PlaybookRepo { Root = root, Library = library, Clients = clients };
    }

    internal static bool IsSymlink(string path)
    {
        try
        {
            FileSystemInfo info = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
            return info.LinkTarget is not null || (info.Exists && info.Attributes.HasFlag(FileAttributes.ReparsePoint));
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static bool TryReadTextSafe(string path, out string content, out string? error)
    {
        content = "";
        error = null;
        try
        {
            var info = new FileInfo(path);
            if (info.LinkTarget is not null || (info.Exists && info.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                error = "Symlinks aren't allowed for repository files.";
                return false;
            }

            if (!info.Exists)
            {
                error = "File not found.";
                return false;
            }

            if (info.Length > MaxFileBytes)
            {
                error = $"File is {info.Length} bytes, which exceeds the {MaxFileBytes} byte limit.";
                return false;
            }

            content = File.ReadAllText(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"Couldn't read file: {ex.Message}";
            return false;
        }
    }

    /// <summary>The playbook a client runs under this ID: its own copy if it has one, otherwise the library's.</summary>
    public PlaybookFile? For(ClientFile client, string id) => client.Own.FirstOrDefault(p => p.Id == id) ?? Library.FirstOrDefault(p => p.Id == id);

    public PlaybookFile? Find(string id) => Library.FirstOrDefault(p => p.Id == id) ?? Clients.SelectMany(c => c.Own).FirstOrDefault(p => p.Id == id);

    public IEnumerable<PlaybookFile> All => Library.Concat(Clients.SelectMany(c => c.Own));

    private static List<PlaybookFile> ReadFolder(string root, string folder)
    {
        if (!Directory.Exists(folder))
        {
            return [];
        }

        if (IsSymlink(folder))
        {
            var relFolder = System.IO.Path.GetRelativePath(root, folder).Replace('\\', '/');
            return [new PlaybookFile(relFolder, System.IO.Path.GetFileName(folder), "", null, [new("", "Symlinks aren't allowed for playbook folders.")])];
        }

        var files = new List<PlaybookFile>();
        foreach (var p in Directory.EnumerateFiles(folder, "*.json").Where(p => System.IO.Path.GetFileName(p) != CatalogFile).Order(StringComparer.Ordinal))
        {
            var rel = System.IO.Path.GetRelativePath(root, p).Replace('\\', '/');
            if (!TryReadTextSafe(p, out var json, out var error))
            {
                files.Add(new PlaybookFile(rel, System.IO.Path.GetFileNameWithoutExtension(p), "", null, [new("", error!)]));
            }
            else
            {
                files.Add(ReadPlaybook(rel, json));
            }
        }

        return files;
    }

    /// <summary>Everything the responder checks, plus what can only be checked here: the file name and the KQL syntax.</summary>
    public static PlaybookFile ReadPlaybook(string path, string json)
    {
        var read = PlaybookReader.Read(json);
        var issues = read.Issues.ToList();
        var fileId = System.IO.Path.GetFileNameWithoutExtension(path);
        if (read.Playbook is { } playbook)
        {
            if (playbook.Id != fileId)
            {
                issues.Add(new("id", $"The file is called {fileId}.json but the id is \"{playbook.Id}\". Make them the same."));
            }

            issues.AddRange(playbook.Lookups.SelectMany(l => KqlErrors(l).Select(e => new PlaybookIssue($"lookup {l.Name}", e))));
            if (playbook.Tests.Count == 0)
            {
                issues.Add(new("tests", "There are no tests. Add at least one, so a later edit can't quietly change what it does.", IsWarning: true));
            }
        }

        return new PlaybookFile(path, fileId, json, issues.Any(i => !i.IsWarning) ? null : read.Playbook, issues);
    }

    private static readonly IncidentContext NoIncident = new() { IncidentArmId = "none" };

    private static IEnumerable<string> KqlErrors(PlaybookLookup lookup)
    {
        if (lookup.Query.Length == 0)
        {
            yield break;
        }

        var query = LookupQuery.Build(lookup.Query, NoIncident);
        KustoCode? code = null;
        try
        {
            code = KustoCode.Parse(query);
        }
        catch (ArgumentException)
        {
            // The parser falls over on a few kinds of broken query, such as h{x}( with a line break before the }.
        }

        if (code is null)
        {
            yield return "The KQL can't be read. Look for a bracket or a quote that's missing or in the wrong place.";
            yield break;
        }

        // LookupQuery.Build appends "\n| take {MaxRows}" directly after the author's query.
        var suffixLength = $"\n{LookupQuery.RowCap}".Length;
        var expectedStart = query.Length - lookup.Query.Length - suffixLength;
        var start = expectedStart >= 0 && query.AsSpan(expectedStart, lookup.Query.Length).SequenceEqual(lookup.Query)
            ? expectedStart
            : query.LastIndexOf(lookup.Query, StringComparison.Ordinal);
        if (start < 0)
        {
            start = 0;
        }

        var lines = new HashSet<int>();
        foreach (var d in code.GetDiagnostics().Where(d => d.Severity == "Error"))
        {
            var at = Math.Clamp(d.Start - start, 0, lookup.Query.Length);
            var line = lookup.Query.AsSpan(0, at).Count('\n') + 1;
            if (!lines.Add(line))
            {
                continue; // One mistake often confuses the parser for the rest of the line.
            }

            var near = lookup.Query[at..Math.Min(lookup.Query.Length, at + 30)].Split('\n')[0].TrimEnd('\r');
            yield return $"The KQL has a mistake on line {line}{(near.Length > 0 ? $", near \"{near}\"" : "")}: {d.Message}";
        }
    }

    private static ClientFile ReadClient(string root, string folder, List<PlaybookFile> library)
    {
        var path = System.IO.Path.Combine(folder, "soar.config.json");
        var relative = System.IO.Path.GetRelativePath(root, path).Replace('\\', '/');
        var name = System.IO.Path.GetFileName(folder);
        var own = ReadFolder(root, System.IO.Path.Combine(folder, "playbooks"));
        if (!TryReadTextSafe(path, out var json, out var error))
        {
            return new ClientFile(relative, name, "", SoarMode.DryRun, new Dictionary<string, SoarMode>(StringComparer.Ordinal), own, [new("", error!)]);
        }

        return ParseClient(relative, name, json, own, library);
    }

    internal static ClientFile ParseClient(string path, string name, string json, List<PlaybookFile> own, List<PlaybookFile> library)
    {
        var issues = new List<PlaybookIssue>();
        var modes = new Dictionary<string, SoarMode>(StringComparer.Ordinal);
        var (tenant, mode) = ("", SoarMode.DryRun);
        try
        {
            if (JsonNode.Parse(json, documentOptions: new() { AllowDuplicateProperties = false }) is not JsonObject config)
            {
                issues.Add(new("", "soar.config.json must be a JSON object."));
                return new ClientFile(path, name, tenant, mode, modes, own, issues, json);
            }

            tenant = StringOf(config["tenantId"]) ?? "";
            mode = Mode(StringOf(config["mode"])) ?? SoarMode.DryRun;
            if (config["playbooks"] is { } rawPlaybooks && rawPlaybooks is not JsonObject)
            {
                issues.Add(new("playbooks", "playbooks must be an object mapping playbook IDs to modes."));
            }

            foreach (var (id, value) in config["playbooks"] as JsonObject ?? [])
            {
                if (Mode(StringOf(value)) is not { } m)
                {
                    issues.Add(new($"playbooks, {id}", "The mode must be \"Off\", \"DryRun\", \"ApprovalOnly\" or \"Enforce\"."));
                    continue;
                }

                modes[id] = m;
                var file = own.FirstOrDefault(p => p.Id == id) ?? library.FirstOrDefault(p => p.Id == id);
                if (file is null)
                {
                    var near = PlaybookReader.Nearest(id, library.Concat(own).Select(p => p.Id));
                    issues.Add(new($"playbooks, {id}", $"There's no playbook called \"{id}\".{(near is null ? "" : $" Did you mean \"{near}\"?")}"));
                }
                else if (m == SoarMode.Enforce && file.Playbook is { Tests.Count: 0 })
                {
                    issues.Add(new($"playbooks, {id}", "It has no tests, so it can't run in Enforce. Add a test, or use ApprovalOnly."));
                }
            }

            foreach (var unused in own.Where(p => !modes.ContainsKey(p.Id)))
            {
                issues.Add(new("playbooks", $"{unused.Path} isn't listed, so it doesn't run.", IsWarning: true));
            }
        }
        catch (JsonException ex)
        {
            issues.Add(new("", $"This isn't valid JSON: {ex.Message}"));
        }

        return new ClientFile(path, name, tenant, mode, modes, own, issues, json);
    }

    private static string? StringOf(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static SoarMode? Mode(string? value) => Enum.TryParse<SoarMode>(value, ignoreCase: false, out var m) && Enum.IsDefined(m) && !int.TryParse(value, out _) ? m : null;
}

/// <summary>A problem to show the user as one line, without a stack trace.</summary>
internal sealed class CliException(string message) : Exception(message);
