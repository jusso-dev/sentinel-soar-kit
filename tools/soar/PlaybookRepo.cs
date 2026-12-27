using System.Text.Json;
using System.Text.Json.Nodes;
using Kusto.Language;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>A playbook file: what's in it, and everything wrong with it.</summary>
internal sealed record PlaybookFile(string Path, string Id, string Json, PlaybookDefinition? Playbook, IReadOnlyList<PlaybookIssue> Issues);

internal sealed record ClientFile(string Path, string Name, string TenantId, SoarMode Mode, IReadOnlyDictionary<string, SoarMode> Playbooks, IReadOnlyList<PlaybookFile> Own, IReadOnlyList<PlaybookIssue> Issues);

/// <summary>The playbooks and client settings in a checkout of this repository.</summary>
internal sealed class PlaybookRepo
{
    public const string CatalogFile = "catalog.json";

    public required string Root { get; init; }
    public required IReadOnlyList<PlaybookFile> Library { get; init; }
    public required IReadOnlyList<ClientFile> Clients { get; init; }

    public static PlaybookRepo Load(string root)
    {
        root = System.IO.Path.GetFullPath(root);
        if (!Directory.Exists(System.IO.Path.Combine(root, "playbooks")))
        {
            throw new CliException($"No playbooks folder in {root}. Run this from the repository, or pass --root.");
        }

        var library = ReadFolder(root, System.IO.Path.Combine(root, "playbooks"));
        var clientsDir = System.IO.Path.Combine(root, "clients");
        var clients = !Directory.Exists(clientsDir) ? [] : Directory.EnumerateDirectories(clientsDir).Order(StringComparer.Ordinal)
            .Where(d => File.Exists(System.IO.Path.Combine(d, "soar.config.json")))
            .Select(d => ReadClient(root, d, library)).ToList();
        return new PlaybookRepo { Root = root, Library = library, Clients = clients };
    }

    /// <summary>The playbook a client runs under this ID: its own copy if it has one, otherwise the library's.</summary>
    public PlaybookFile? For(ClientFile client, string id) => client.Own.FirstOrDefault(p => p.Id == id) ?? Library.FirstOrDefault(p => p.Id == id);

    public PlaybookFile? Find(string id) => Library.FirstOrDefault(p => p.Id == id) ?? Clients.SelectMany(c => c.Own).FirstOrDefault(p => p.Id == id);

    public IEnumerable<PlaybookFile> All => Library.Concat(Clients.SelectMany(c => c.Own));

    private static List<PlaybookFile> ReadFolder(string root, string folder) => !Directory.Exists(folder) ? [] :
        [.. Directory.EnumerateFiles(folder, "*.json").Where(p => System.IO.Path.GetFileName(p) != CatalogFile).Order(StringComparer.Ordinal)
            .Select(p => ReadPlaybook(System.IO.Path.GetRelativePath(root, p).Replace('\\', '/'), File.ReadAllText(p)))];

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
        var code = KustoCode.Parse(query);
        // Everything before the author's text is ours: one let per line, then a blank or the last let.
        var start = query.IndexOf(lookup.Query, StringComparison.Ordinal);
        var lines = new HashSet<int>();
        foreach (var d in code.GetDiagnostics().Where(d => d.Severity == "Error"))
        {
            var at = Math.Clamp(d.Start - start, 0, lookup.Query.Length);
            var line = lookup.Query.AsSpan(0, at).Count('\n') + 1;
            if (!lines.Add(line))
            {
                continue; // One mistake often confuses the parser for the rest of the line.
            }

            var near = lookup.Query[at..Math.Min(lookup.Query.Length, at + 30)].Split('\n')[0];
            yield return $"The KQL has a mistake on line {line}{(near.Length > 0 ? $", near \"{near}\"" : "")}: {d.Message}";
        }
    }

    private static ClientFile ReadClient(string root, string folder, List<PlaybookFile> library)
    {
        var path = System.IO.Path.Combine(folder, "soar.config.json");
        var relative = System.IO.Path.GetRelativePath(root, path).Replace('\\', '/');
        return ParseClient(relative, System.IO.Path.GetFileName(folder), File.ReadAllText(path), ReadFolder(root, System.IO.Path.Combine(folder, "playbooks")), library);
    }

    internal static ClientFile ParseClient(string path, string name, string json, List<PlaybookFile> own, List<PlaybookFile> library)
    {
        var issues = new List<PlaybookIssue>();
        var modes = new Dictionary<string, SoarMode>(StringComparer.Ordinal);
        var (tenant, mode) = ("", SoarMode.DryRun);
        try
        {
            var config = JsonNode.Parse(json, documentOptions: new() { AllowDuplicateProperties = false }) as JsonObject ?? [];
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

        return new ClientFile(path, name, tenant, mode, modes, own, issues);
    }

    private static string? StringOf(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static SoarMode? Mode(string? value) => Enum.TryParse<SoarMode>(value, ignoreCase: false, out var m) && Enum.IsDefined(m) && !int.TryParse(value, out _) ? m : null;
}

/// <summary>A problem to show the user as one line, without a stack trace.</summary>
internal sealed class CliException(string message) : Exception(message);
