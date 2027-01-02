using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>
/// Everyday SOC triage helpers for the CLI: listing playbooks and client modes, matching an alert or exported Sentinel
/// incident against every playbook, and parsing <c>--given fact=value</c> overrides for dry-run simulations.
/// </summary>
internal static partial class Simulator
{
    private static readonly Regex LookupNameRegex = LookupNamePattern();
    private static readonly Regex LookupFieldRegex = LookupFieldPattern();

    [GeneratedRegex("^[a-z][A-Za-z0-9]{0,29}$", RegexOptions.CultureInvariant)]
    private static partial Regex LookupNamePattern();

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant)]
    private static partial Regex LookupFieldPattern();

    private static readonly string[] IndicatorTypes = ["ip", "domain", "url", "file"];

    public static int List(PlaybookRepo repo, string? clientName, bool asJson, TextWriter output, JsonSerializerOptions jsonOptions)
    {
        var client = clientName is null ? null : FindClient(repo, clientName);
        var entries = CollectEntries(repo, client);

        if (asJson)
        {
            var payload = new JsonObject();
            if (client is not null)
            {
                payload["client"] = client.Name;
                payload["clientMode"] = client.Mode.ToString();
            }

            payload["playbooks"] = new JsonArray([.. entries.Select(e => EntryToJson(e, client))]);
            output.WriteLine(payload.ToJsonString(jsonOptions));
            return 0;
        }

        if (client is null)
        {
            foreach (var e in entries)
            {
                PrintListEntry(e, output);
            }

            output.WriteLine(
                $"\n{entries.Count} {(entries.Count == 1 ? "playbook" : "playbooks")}. Run \"soar explain <id>\" for details, or \"soar match --alert \\\"...\\\"\" to see what runs on an alert.");
            return 0;
        }

        output.WriteLine($"Client {client.Name} (overall mode: {client.Mode})");
        var enabled = entries.Where(e => e.EffectiveMode != SoarMode.Off).ToList();
        var off = entries.Where(e => e.EffectiveMode == SoarMode.Off).ToList();

        output.WriteLine($"\nEnabled ({enabled.Count}):");
        if (enabled.Count == 0)
        {
            output.WriteLine("  none");
        }
        else
        {
            foreach (var e in enabled)
            {
                PrintClientEntry(e, client.Mode, output);
            }
        }

        if (off.Count > 0)
        {
            output.WriteLine($"\nOff ({off.Count}):");
            foreach (var e in off)
            {
                var overrideNote = e.IsOverride ? " (client override)" : "";
                var configuredNote = e.ConfiguredMode != SoarMode.Off ? $" (configured {e.ConfiguredMode}, capped by client {client.Mode})" : "";
                var title = e.File.Playbook?.Name ?? "(invalid)";
                output.WriteLine($"  {e.File.Id,-24} {title}{overrideNote}{configuredNote}");
            }
        }

        return 0;
    }

    public static int Match(
        PlaybookRepo repo,
        string cwd,
        string? sample,
        string? fileArg,
        string? alertName,
        string? severityArg,
        IReadOnlyList<string> products,
        IReadOnlyList<string> tactics,
        IReadOnlyList<string> hasEntities,
        IReadOnlyList<string> tags,
        IReadOnlyList<string> givenArgs,
        string? clientName,
        bool includeAll,
        bool asJson,
        TextWriter output,
        JsonSerializerOptions jsonOptions)
    {
        var tester = new PlaybookTester(repo.Root);
        var (label, incident) = ResolveIncident(tester, repo.Root, cwd, sample, fileArg, alertName, severityArg, products, tactics, hasEntities, tags);
        var given = ParseGiven(givenArgs);
        var client = clientName is null ? null : FindClient(repo, clientName);
        var entries = CollectEntries(repo, client);

        var matches = new List<MatchResult>();
        var skippedInvalid = new List<PlaybookFile>();
        foreach (var e in entries)
        {
            if (e.File.Playbook is not { } playbook)
            {
                skippedInvalid.Add(e.File);
                continue;
            }

            if (!playbook.Trigger.Matches(incident))
            {
                continue;
            }

            var plan = tester.Plan(playbook, incident, given.Count > 0 ? given : null);
            matches.Add(new(e, playbook, plan));
        }

        var activeMatches = client is null ? matches : [.. matches.Where(m => m.Entry.EffectiveMode != SoarMode.Off)];
        var offMatches = client is null ? [] : matches.Where(m => m.Entry.EffectiveMode == SoarMode.Off).ToList();
        var displayed = includeAll || client is null ? matches : activeMatches;

        if (asJson)
        {
            var payload = new JsonObject
            {
                ["incident"] = IncidentSummaryJson(label, incident),
                ["given"] = GivenJson(given),
                ["evaluated"] = entries.Count - skippedInvalid.Count,
                ["matched"] = activeMatches.Count,
            };
            if (client is not null)
            {
                payload["client"] = client.Name;
                payload["clientMode"] = client.Mode.ToString();
                payload["matchedWhenOff"] = offMatches.Count;
            }

            payload["matches"] = new JsonArray([.. displayed.Select(m => MatchToJson(m, client))]);
            if (skippedInvalid.Count > 0)
            {
                payload["invalid"] = new JsonArray([.. skippedInvalid.Select(f => (JsonNode)f.Id)]);
            }

            output.WriteLine(payload.ToJsonString(jsonOptions));
            return 0;
        }

        output.WriteLine($"Incident: {DescribeIncident(label, incident)}");
        if (given.Count > 0)
        {
            output.WriteLine($"Given:    {FormatGiven(given)}");
        }

        if (client is not null)
        {
            output.WriteLine($"Client:   {client.Name} (overall mode: {client.Mode})");
        }

        output.WriteLine();
        if (displayed.Count == 0)
        {
            output.WriteLine(client is null ? "No playbooks matched this incident." : $"No enabled playbooks matched this incident for {client.Name}.");
        }
        else
        {
            foreach (var m in displayed)
            {
                PrintMatch(m, client, output);
            }
        }

        var validCount = entries.Count - skippedInvalid.Count;
        if (client is null)
        {
            output.WriteLine($"{matches.Count} of {validCount} {(validCount == 1 ? "playbook" : "playbooks")} matched.");
        }
        else
        {
            output.WriteLine($"{activeMatches.Count} enabled {(activeMatches.Count == 1 ? "playbook" : "playbooks")} matched for {client.Name}.");
            if (!includeAll && offMatches.Count > 0)
            {
                var names = string.Join(", ", offMatches.Select(m => m.Playbook.Id));
                output.WriteLine($"{offMatches.Count} more would match if turned on for {client.Name}: {names} (pass --all to preview).");
            }
        }

        if (skippedInvalid.Count > 0)
        {
            output.WriteLine($"Skipped {skippedInvalid.Count} invalid {(skippedInvalid.Count == 1 ? "playbook" : "playbooks")}: {string.Join(", ", skippedInvalid.Select(f => f.Id))}. Run \"soar check\".");
        }

        if (given.Count == 0 && displayed.Any(m => m.Plan.Notes.Count > 0 || m.Playbook.Lookups.Count > 0 || m.Playbook.Steps.Any(s => s.When is not null)))
        {
            output.WriteLine("\nNothing was looked up, so enrichment and lookup facts count as unknown here (accounts are treated as non-protected unless --given incident.involvesProtectedIdentity=true|null is passed). Pass --given fact=value to simulate values.");
        }

        return 0;
    }

    public static int Try(
        PlaybookRepo repo,
        PlaybookDefinition playbook,
        string cwd,
        string? sample,
        string? fileArg,
        IReadOnlyList<string> givenArgs,
        bool asJson,
        TextWriter output,
        JsonSerializerOptions jsonOptions)
    {
        if (sample is not null && fileArg is not null)
        {
            throw new CliException("Use either --sample or --file, not both.");
        }

        var tester = new PlaybookTester(repo.Root);
        var given = ParseGiven(givenArgs);
        var scenarios = new List<(string Name, IncidentContext Incident)>();
        if (fileArg is not null)
        {
            var (label, incident) = LoadIncidentFile(fileArg, cwd, repo.Root);
            scenarios.Add((label, incident));
        }
        else if (sample is not null)
        {
            scenarios.Add((sample, tester.Sample(sample)));
        }
        else
        {
            foreach (var name in tester.Samples)
            {
                scenarios.Add((name, tester.Sample(name)));
            }
        }

        if (asJson)
        {
            var results = new JsonArray();
            foreach (var (name, incident) in scenarios)
            {
                var runs = playbook.Trigger.Matches(incident);
                var item = new JsonObject
                {
                    ["sample"] = name,
                    ["alertNames"] = StringArray(incident.AlertKinds),
                    ["severity"] = incident.Severity.ToString(),
                    ["runs"] = runs,
                };
                if (runs)
                {
                    var plan = tester.Plan(playbook, incident, given.Count > 0 ? given : null);
                    item["steps"] = StepsJson(plan, SoarMode.Enforce);
                    item["notes"] = StringArray(plan.Notes);
                }

                results.Add(item);
            }

            var payload = new JsonObject
            {
                ["playbook"] = playbook.Id,
                ["given"] = GivenJson(given),
                ["results"] = results,
            };
            output.WriteLine(payload.ToJsonString(jsonOptions));
            return 0;
        }

        if (given.Count > 0)
        {
            output.WriteLine($"Given: {FormatGiven(given)}\n");
        }

        foreach (var (name, incident) in scenarios)
        {
            if (!playbook.Trigger.Matches(incident))
            {
                output.WriteLine($"{name}: doesn't run (\"{string.Join("\", \"", incident.AlertKinds)}\", {incident.Severity})");
                continue;
            }

            var plan = tester.Plan(playbook, incident, given.Count > 0 ? given : null);
            output.WriteLine($"{name}: runs (\"{string.Join("\", \"", incident.AlertKinds)}\", {incident.Severity})");
            foreach (var s in plan.Steps)
            {
                output.WriteLine($"    {(s.Mode == ActionMode.RequiresApproval ? "asks to " : "does    ")} {SoarCards.DescribeStep(s)}");
            }

            foreach (var n in plan.Notes)
            {
                output.WriteLine($"    note     {n}");
            }
        }

        output.WriteLine(given.Count == 0
            ? "\nNothing was looked up, so anything that needs a lookup counts as unknown here. Pass --given fact=value or use a test with \"given\" to try values."
            : "\nFacts not passed with --given count as unknown here.");
        return 0;
    }

    internal static Dictionary<string, FactValue> ParseGiven(IReadOnlyList<string> rawArgs)
    {
        var given = new Dictionary<string, FactValue>(StringComparer.Ordinal);
        foreach (var raw in rawArgs)
        {
            var eq = raw.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                throw new CliException($"Invalid --given \"{raw}\". Use fact=value, for example --given user.riskLevel=high.");
            }

            var name = raw[..eq].Trim();
            var valueText = raw[(eq + 1)..].Trim();
            if (PlaybookFacts.TryGet(name, out var fact))
            {
                given[name] = ParseFactValue(fact, valueText);
                continue;
            }

            if (PlaybookFacts.TryParseLookup(name, out var lookup, out var field)
                && LookupNameRegex.IsMatch(lookup) && LookupFieldRegex.IsMatch(field))
            {
                if (string.Equals(valueText, "null", StringComparison.OrdinalIgnoreCase))
                {
                    given[name] = FactValue.Unknown;
                }
                else if (field == PlaybookFacts.RowsField)
                {
                    if (!int.TryParse(valueText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var rows) || rows < 0)
                    {
                        throw new CliException($"{name} must be a whole number (0 or more), not \"{valueText}\".");
                    }

                    given[name] = FactValue.Number(rows);
                }
                else
                {
                    given[name] = FactValue.Text(valueText);
                }

                continue;
            }

            var near = PlaybookReader.Nearest(name, PlaybookFacts.All.Select(f => f.Name));
            throw new CliException($"There's no fact called \"{name}\".{(near is null ? "" : $" Did you mean \"{near}\"?")}");
        }

        return given;
    }

    private static FactValue ParseFactValue(PlaybookFact fact, string valueText)
    {
        if (string.Equals(valueText, "null", StringComparison.OrdinalIgnoreCase))
        {
            return FactValue.Unknown;
        }

        if (fact.Kind == FactKind.YesNo)
        {
            if (string.Equals(valueText, "true", StringComparison.OrdinalIgnoreCase))
            {
                return FactValue.YesNo(true);
            }

            if (string.Equals(valueText, "false", StringComparison.OrdinalIgnoreCase))
            {
                return FactValue.YesNo(false);
            }

            throw new CliException($"{fact.Name} is yes or no: use true, false or null, not \"{valueText}\".");
        }

        if (fact.Kind == FactKind.Number)
        {
            if (fact.Name is "incident.usersWhoClickedCount" or "incident.usersWhoOpenedCount")
            {
                if (!decimal.TryParse(valueText, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var whole)
                    || whole < 0 || decimal.Truncate(whole) != whole || whole > int.MaxValue)
                {
                    throw new CliException($"{fact.Name} must be a whole number (0 or more), not \"{valueText}\".");
                }

                return FactValue.Number((int)whole);
            }

            if (!double.TryParse(valueText, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var num) || !double.IsFinite(num))
            {
                throw new CliException($"{fact.Name} is a number, not \"{valueText}\".");
            }

            return new FactValue(true, [valueText]);
        }

        if (fact.Name == "indicator.type")
        {
            var match = IndicatorTypes.FirstOrDefault(t => t.Equals(valueText, StringComparison.OrdinalIgnoreCase));
            return match is not null ? FactValue.Text(match)
                : throw new CliException($"indicator.type must be {Explainer.Or(IndicatorTypes)}, not \"{valueText}\".");
        }

        if (fact.Kind == FactKind.Level && fact.Levels.Count > 0)
        {
            var match = fact.Levels.FirstOrDefault(l => l.Equals(valueText, StringComparison.OrdinalIgnoreCase));
            return match is not null ? FactValue.Text(match)
                : throw new CliException($"{fact.Name} must be {Explainer.Or(fact.Levels)}, not \"{valueText}\".");
        }

        if (fact.Kind == FactKind.List)
        {
            var items = valueText.Length == 0 ? [] : valueText.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            return FactValue.List(items);
        }

        return FactValue.Text(valueText);
    }

    internal static (string Label, IncidentContext Incident) LoadIncidentFile(string fileArg, string cwd, string? root)
    {
        if (string.IsNullOrWhiteSpace(fileArg) || fileArg.Contains('\0', StringComparison.Ordinal))
        {
            throw new CliException($"Invalid incident file path: \"{fileArg}\".");
        }

        string full;
        try
        {
            if (Path.IsPathRooted(fileArg))
            {
                full = Path.GetFullPath(fileArg);
            }
            else
            {
                var fromCwd = Path.GetFullPath(Path.Combine(cwd, fileArg));
                var fromRoot = root is null ? null : Path.GetFullPath(Path.Combine(root, fileArg));
                full = Path.Exists(fromCwd) || PlaybookRepo.IsSymlink(fromCwd) ? fromCwd
                    : fromRoot is not null && (Path.Exists(fromRoot) || PlaybookRepo.IsSymlink(fromRoot)) ? fromRoot
                    : fromCwd;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException($"Invalid incident file path \"{fileArg}\": {ex.Message}");
        }

        if (Directory.Exists(full))
        {
            throw new CliException($"Not an incident file (it's a folder): {fileArg}");
        }

        if (!File.Exists(full) && !PlaybookRepo.IsSymlink(full))
        {
            throw new CliException($"Incident file not found: {fileArg}");
        }

        if (!PlaybookRepo.TryReadTextSafe(full, out var json, out var readError))
        {
            throw new CliException($"Incident file {fileArg}: {readError}");
        }

        if (!SentinelIncidentParser.TryParse(json, out var incident, out var parseError))
        {
            throw new CliException($"Incident file {fileArg}: {parseError}");
        }

        return (fileArg.Replace('\\', '/'), incident!);
    }

    private static (string Label, IncidentContext Incident) ResolveIncident(
        PlaybookTester tester,
        string root,
        string cwd,
        string? sample,
        string? fileArg,
        string? alertName,
        string? severityArg,
        IReadOnlyList<string> products,
        IReadOnlyList<string> tactics,
        IReadOnlyList<string> hasEntities,
        IReadOnlyList<string> tags)
    {
        var sources = (sample is not null ? 1 : 0) + (fileArg is not null ? 1 : 0) + (alertName is not null ? 1 : 0);
        if (sources == 0)
        {
            throw new CliException("Say which incident to match: use --alert \"<name>\", --sample <name>, or --file <incident.json>.");
        }

        if (sources > 1)
        {
            throw new CliException("Use only one of --alert, --sample or --file.");
        }

        var hasAdHocExtras = severityArg is not null || products.Count > 0 || tactics.Count > 0 || hasEntities.Count > 0 || tags.Count > 0;
        if (alertName is null && hasAdHocExtras)
        {
            throw new CliException("--severity, --product, --tactic, --has and --tag can only be used with --alert.");
        }

        if (sample is not null)
        {
            return (sample, tester.Sample(sample));
        }

        if (fileArg is not null)
        {
            return LoadIncidentFile(fileArg, cwd, root);
        }

        var incident = BuildAdHocIncident(alertName!, severityArg, products, tactics, hasEntities, tags);
        return (alertName!, incident);
    }

    internal static IncidentContext BuildAdHocIncident(
        string alertName,
        string? severityArg,
        IReadOnlyList<string> rawProducts,
        IReadOnlyList<string> rawTactics,
        IReadOnlyList<string> rawEntities,
        IReadOnlyList<string> rawTags)
    {
        var trimmedAlert = alertName.Trim();
        if (trimmedAlert.Length == 0)
        {
            throw new CliException("--alert is empty.");
        }

        var severity = IncidentSeverity.Medium;
        if (severityArg is not null)
        {
            if (int.TryParse(severityArg, out _) || !Enum.TryParse(severityArg, ignoreCase: true, out severity) || !Enum.IsDefined(severity))
            {
                throw new CliException($"--severity must be {Explainer.Or(PlaybookFacts.Severities)}, not \"{severityArg}\".");
            }
        }

        var products = SplitValues(rawProducts);
        var tactics = new List<string>();
        foreach (var raw in SplitValues(rawTactics))
        {
            var matched = PlaybookReader.Tactics.FirstOrDefault(t => t.Equals(raw, StringComparison.OrdinalIgnoreCase));
            if (matched is null)
            {
                var near = PlaybookReader.Nearest(raw, PlaybookReader.Tactics);
                throw new CliException($"\"{raw}\" isn't a MITRE tactic Sentinel uses.{(near is null ? "" : $" Did you mean \"{near}\"?")}");
            }

            if (!tactics.Contains(matched, StringComparer.OrdinalIgnoreCase))
            {
                tactics.Add(matched);
            }
        }

        var entities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in SplitValues(rawEntities))
        {
            var matched = PlaybookTrigger.EntityNames.FirstOrDefault(e => e.Equals(raw, StringComparison.OrdinalIgnoreCase));
            if (matched is null)
            {
                throw new CliException($"--has \"{raw}\" isn't an entity kind. Use {Explainer.Or(PlaybookTrigger.EntityNames)}.");
            }

            entities.Add(matched);
        }

        var tags = SplitValues(rawTags);
        var testIncident = new PlaybookTestIncident
        {
            AlertName = trimmedAlert,
            Severity = severity,
            Products = products,
            Tactics = tactics,
            Tags = tags,
            Accounts = entities.Contains("account") ? ["alice@contoso.com"] : [],
            Devices = entities.Contains("device") ? ["ws-0042"] : [],
            Ips = entities.Contains("ip") ? ["203.0.113.50"] : [],
            Domains = entities.Contains("domain") ? ["bad.example"] : [],
            Urls = entities.Contains("url") ? ["https://bad.example/login"] : [],
            Files = entities.Contains("file") ? ["87662bc3d60e4200ceaf7aae249d1c343f4b83c9"] : [],
            Emails = entities.Contains("email") ? [new PlaybookTestEmail("billing@bad.example", "alice@contoso.com", "Overdue invoice", ["Phish"])] : [],
        };

        var incident = PlaybookTester.Build(testIncident);
        return entities.Contains("app")
            ? incident with { Applications = [new ApplicationEntity("00000000-0000-4000-8000-0000000000aa", "Test app")] }
            : incident;
    }

    private static List<string> SplitValues(IReadOnlyList<string> raw) =>
        [.. raw.SelectMany(v => v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)).Distinct(StringComparer.OrdinalIgnoreCase)];

    private static ClientFile FindClient(PlaybookRepo repo, string name)
    {
        var client = repo.Clients.FirstOrDefault(c => c.Name.Equals(name, StringComparison.Ordinal));
        if (client is not null)
        {
            return client;
        }

        var near = PlaybookReader.Nearest(name, repo.Clients.Select(c => c.Name));
        var available = repo.Clients.Count == 0 ? " No clients found under clients/." : $" Clients: {string.Join(", ", repo.Clients.Select(c => c.Name))}.";
        throw new CliException($"There's no client called \"{name}\".{(near is null ? available : $" Did you mean \"{near}\"?")}");
    }

    private static List<PlaybookEntry> CollectEntries(PlaybookRepo repo, ClientFile? client)
    {
        if (client is null)
        {
            return [.. repo.Library.OrderBy(p => p.Id, StringComparer.Ordinal).Select(p => new PlaybookEntry(p, false, SoarMode.Enforce, SoarMode.Enforce))];
        }

        var ids = repo.Library.Select(p => p.Id).Concat(client.Own.Select(p => p.Id)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        var entries = new List<PlaybookEntry>();
        foreach (var id in ids)
        {
            var own = client.Own.FirstOrDefault(p => p.Id == id);
            var file = own ?? repo.Library.First(p => p.Id == id);
            var configured = client.Playbooks.TryGetValue(id, out var m) ? m : SoarMode.Off;
            var effective = ModePolicy.Cap(configured, client.Mode);
            entries.Add(new(file, own is not null, configured, effective));
        }

        return entries;
    }

    private static void PrintListEntry(PlaybookEntry e, TextWriter output)
    {
        if (e.File.Playbook is not { } p)
        {
            var firstIssue = e.File.Issues.Count > 0 ? e.File.Issues[0].Message : "has mistakes";
            output.WriteLine($"{e.File.Id,-24} INVALID ({firstIssue})");
            return;
        }

        var (auto, ask) = ActionSummary(p);
        var trigger = string.Join("; ", Explainer.Trigger(p.Trigger));
        output.WriteLine($"{p.Id,-24} {p.Name}");
        output.WriteLine($"  runs on: {trigger}");
        output.WriteLine($"  auto: {FormatList(auto)}  |  asks: {FormatList(ask)}");
    }

    private static void PrintClientEntry(PlaybookEntry e, SoarMode clientMode, TextWriter output)
    {
        var capNote = e.ConfiguredMode != e.EffectiveMode ? $" (configured {e.ConfiguredMode}, capped by client {clientMode})" : "";
        var overrideNote = e.IsOverride ? " (client override)" : "";
        if (e.File.Playbook is not { } p)
        {
            output.WriteLine($"  {e.File.Id,-24} [{e.EffectiveMode}]{capNote}{overrideNote}  INVALID");
            return;
        }

        var (auto, ask) = ActionSummary(p);
        output.WriteLine($"  {p.Id,-24} [{e.EffectiveMode}]{capNote}{overrideNote}  {p.Name}");
        output.WriteLine($"    auto: {FormatList(auto)}  |  asks: {FormatList(ask)}");
    }

    private static void PrintMatch(MatchResult m, ClientFile? client, TextWriter output)
    {
        var mode = client is null ? SoarMode.Enforce : m.Entry.EffectiveMode;
        var prefix = client is not null && mode == SoarMode.Off ? "OFF  " : "MATCH";
        var modeTag = client is null ? "" : mode == SoarMode.Off ? " [Off]" : $" [{mode}]";
        var overrideTag = m.Entry.IsOverride ? " (client override)" : "";
        output.WriteLine($"{prefix}  {m.Playbook.Id}  ({m.Playbook.Name}){modeTag}{overrideTag}");

        if (m.Plan.Steps.Count == 0)
        {
            output.WriteLine("    (no steps would run)");
        }
        else
        {
            // When previewing an Off playbook via --all, show what it would do in Enforce.
            var previewMode = mode == SoarMode.Off ? ModePolicy.Cap(SoarMode.Enforce, client?.Mode) : mode;
            foreach (var s in m.Plan.Steps)
            {
                var verb = ModePolicy.Resolve(previewMode, s.Mode) switch
                {
                    StepExecution.Execute => "does    ",
                    StepExecution.AwaitApproval => "asks to ",
                    StepExecution.DryRun => "dry-run ",
                    _ => "skips   ",
                };
                output.WriteLine($"    {verb} {SoarCards.DescribeStep(s)}");
            }
        }

        foreach (var n in m.Plan.Notes)
        {
            output.WriteLine($"    note     {n}");
        }

        output.WriteLine();
    }

    private static (List<string> Auto, List<string> Ask) ActionSummary(PlaybookDefinition p)
    {
        var auto = new List<string>();
        var ask = new List<string>();
        foreach (var s in p.Steps)
        {
            var isNotify = PlaybookActions.TryGet(s.Do, out var a) && a.NotifyOnly;
            var target = !isNotify && s.Approval == StepApproval.Required ? ask : auto;
            if (!target.Contains(s.Do, StringComparer.Ordinal))
            {
                target.Add(s.Do);
            }
        }

        return (auto, ask);
    }

    private static string FormatList(List<string> values) => values.Count == 0 ? "none" : string.Join(", ", values);

    private static string DescribeIncident(string label, IncidentContext incident)
    {
        var alerts = incident.AlertKinds.Count > 0 ? $"\"{string.Join("\", \"", incident.AlertKinds)}\"" : $"\"{label}\"";
        var entities = EntityKinds(incident);
        return entities.Count == 0
            ? $"{alerts} ({incident.Severity})"
            : $"{alerts} ({incident.Severity}; {string.Join(", ", entities)})";
    }

    private static List<string> EntityKinds(IncidentContext incident)
    {
        var list = new List<string>();
        if (incident.Accounts.Count > 0) list.Add($"{incident.Accounts.Count} {(incident.Accounts.Count == 1 ? "account" : "accounts")}");
        if (incident.Hosts.Count > 0) list.Add($"{incident.Hosts.Count} {(incident.Hosts.Count == 1 ? "device" : "devices")}");
        var ips = incident.Indicators.Count(i => i.Type == IndicatorType.IpAddress);
        if (ips > 0) list.Add($"{ips} {(ips == 1 ? "ip" : "ips")}");
        var domains = incident.Indicators.Count(i => i.Type == IndicatorType.DomainName);
        if (domains > 0) list.Add($"{domains} {(domains == 1 ? "domain" : "domains")}");
        var urls = incident.Indicators.Count(i => i.Type == IndicatorType.Url);
        if (urls > 0) list.Add($"{urls} {(urls == 1 ? "url" : "urls")}");
        var files = incident.Indicators.Count(i => PlaybookFacts.IndicatorTypeName(i.Type) == "file");
        if (files > 0) list.Add($"{files} {(files == 1 ? "file" : "files")}");
        if (incident.MailMessages.Count > 0) list.Add($"{incident.MailMessages.Count} {(incident.MailMessages.Count == 1 ? "email" : "emails")}");
        if (incident.Applications.Count > 0) list.Add($"{incident.Applications.Count} {(incident.Applications.Count == 1 ? "app" : "apps")}");
        return list;
    }

    private static string FormatGiven(IReadOnlyDictionary<string, FactValue> given) =>
        string.Join(", ", given.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={(kv.Value.Known ? kv.Value.Display : "null")}"));

    private static JsonObject EntryToJson(PlaybookEntry e, ClientFile? client)
    {
        var obj = new JsonObject
        {
            ["id"] = e.File.Id,
            ["path"] = e.File.Path,
            ["valid"] = e.File.Playbook is not null,
        };
        if (e.File.Playbook is { } p)
        {
            var (auto, ask) = ActionSummary(p);
            obj["name"] = p.Name;
            obj["description"] = p.Description;
            obj["owner"] = p.Owner;
            obj["trigger"] = StringArray(Explainer.Trigger(p.Trigger));
            obj["automatic"] = StringArray(auto);
            obj["approval"] = StringArray(ask);
            obj["tests"] = p.Tests.Count;
        }

        if (client is not null)
        {
            obj["override"] = e.IsOverride;
            obj["configuredMode"] = e.ConfiguredMode.ToString();
            obj["effectiveMode"] = e.EffectiveMode.ToString();
        }

        return obj;
    }

    private static JsonObject IncidentSummaryJson(string label, IncidentContext incident) => new()
    {
        ["source"] = label,
        ["alertNames"] = StringArray(incident.AlertKinds),
        ["severity"] = incident.Severity.ToString(),
        ["products"] = StringArray(incident.ProductNames),
        ["tactics"] = StringArray(incident.Tactics),
        ["tags"] = StringArray(incident.Labels),
        ["entities"] = StringArray(EntityKinds(incident)),
    };

    private static JsonObject GivenJson(IReadOnlyDictionary<string, FactValue> given)
    {
        var obj = new JsonObject();
        foreach (var (k, v) in given.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            obj[k] = !v.Known ? null : v.Items.Count == 1 ? (JsonNode)v.Items[0] : StringArray(v.Items);
        }

        return obj;
    }

    private static JsonObject MatchToJson(MatchResult m, ClientFile? client)
    {
        var mode = client is null ? SoarMode.Enforce : m.Entry.EffectiveMode;
        var previewMode = mode == SoarMode.Off ? ModePolicy.Cap(SoarMode.Enforce, client?.Mode) : mode;
        var obj = new JsonObject
        {
            ["id"] = m.Playbook.Id,
            ["name"] = m.Playbook.Name,
            ["path"] = m.Entry.File.Path,
        };
        if (client is not null)
        {
            obj["override"] = m.Entry.IsOverride;
            obj["configuredMode"] = m.Entry.ConfiguredMode.ToString();
            obj["effectiveMode"] = m.Entry.EffectiveMode.ToString();
            obj["enabled"] = mode != SoarMode.Off;
        }

        obj["steps"] = StepsJson(m.Plan, previewMode);
        obj["notes"] = StringArray(m.Plan.Notes);
        return obj;
    }

    private static JsonArray StepsJson(ResponsePlan plan, SoarMode mode) => new([.. plan.Steps.Select(s => (JsonNode)new JsonObject
    {
        ["action"] = s.ActionName,
        ["target"] = s.TargetId,
        ["execution"] = ModePolicy.Resolve(mode, s.Mode).ToString(),
        ["description"] = SoarCards.DescribeStep(s),
    })]);

    private static JsonArray StringArray(IEnumerable<string> values) => new([.. values.Select(v => (JsonNode)v)]);

    private sealed record PlaybookEntry(PlaybookFile File, bool IsOverride, SoarMode ConfiguredMode, SoarMode EffectiveMode);
    private sealed record MatchResult(PlaybookEntry Entry, PlaybookDefinition Playbook, ResponsePlan Plan);
}
