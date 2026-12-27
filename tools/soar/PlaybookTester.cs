using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Parsing;
using Soar.Core.Playbooks;
using Soar.Core.Validation;
using Soar.Core.Workflow;

namespace Soar.Cli;

internal sealed record TestOutcome(string Playbook, string Test, bool Passed, IReadOnlyList<string> Problems);

/// <summary>
/// Runs a playbook against a pretend incident with the real trigger matcher and planner. Nothing is looked up: facts
/// come from the test's <c>given</c>, and anything not given is unknown, exactly as when a lookup fails.
/// </summary>
internal sealed class PlaybookTester(string root)
{
    /// <summary>A Tuesday, 10:00 UTC, so business-hours facts don't depend on when CI runs.</summary>
    private static readonly DateTimeOffset Now = new(2026, 11, 17, 10, 0, 0, TimeSpan.Zero);

    private const string ArmId = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel/providers/Microsoft.SecurityInsights/Incidents/a1b2c3d4-0001-4000-8000-0000000000ff";

    private readonly PlaybookPlanner _planner = new(new FixedOptions(new SoarOptions { Mode = SoarMode.Enforce }));

    public string SamplesFolder => Path.Combine(root, "tests", "fixtures", "incidents");
    public IEnumerable<string> Samples => !Directory.Exists(SamplesFolder) || PlaybookRepo.IsSymlink(SamplesFolder) ? []
        : Directory.EnumerateFiles(SamplesFolder, "*.json").Where(p => !PlaybookRepo.IsSymlink(p)).Select(p => Path.GetFileNameWithoutExtension(p)).Order(StringComparer.Ordinal);

    public TestOutcome Run(PlaybookDefinition playbook, PlaybookTest test)
    {
        var problems = new List<string>();
        IncidentContext incident;
        try
        {
            if (test.Incident is { } described)
            {
                incident = Build(described);
            }
            else if (!string.IsNullOrWhiteSpace(test.Sample))
            {
                incident = Sample(test.Sample);
            }
            else
            {
                throw new CliException("Test has neither an inline incident nor a sample name.");
            }
        }
        catch (CliException ex)
        {
            return new(playbook.Id, test.Name, false, [ex.Message]);
        }

        var runs = playbook.Trigger.Matches(incident);
        if (runs != test.Runs)
        {
            problems.Add(test.Runs ? "It should run for this incident, but the trigger doesn't match." : "It shouldn't run for this incident, but the trigger matches.");
        }
        else if (runs)
        {
            var plan = Plan(playbook, incident, test.Given);
            Compare(problems, "automatically", test.Automatic, plan.Steps.Where(s => s.Mode != ActionMode.RequiresApproval));
            Compare(problems, "after approval", test.Approval, plan.ApprovalSteps);
            if (problems.Count > 0)
            {
                problems.AddRange(plan.Notes.Select(n => $"Note: {n}"));
            }
        }

        return new(playbook.Id, test.Name, problems.Count == 0, problems);
    }

    public ResponsePlan Plan(PlaybookDefinition playbook, IncidentContext incident, IReadOnlyDictionary<string, FactValue>? given = null)
    {
        var plan = _planner.Plan(playbook, Pretend(incident, given ?? new Dictionary<string, FactValue>()), new PlanOptions(Given: given));

        // On an incident with other alerts too, a real run looks up which entities are on the matching ones. Here that
        // can't be known, so this shows what a real run does when the lookup fails.
        var about = playbook.Trigger.Match(incident).Alerts;
        var others = incident.Alerts.Count - about.Count;
        return about.Count == 0 || others == 0 ? plan
            : PlanRules.ForFocus(plan, new AlertFocus([.. about.Select(a => a.Name)], others, EntitiesKnown: false, []), followUp: false, incident, new FanOutOptions());
    }

    public IncidentContext Sample(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name is "." or ".."
            || name.Contains('/', StringComparison.Ordinal) || name.Contains('\\', StringComparison.Ordinal)
            || name.Contains('\0', StringComparison.Ordinal) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            throw new CliException($"There's no sample incident called \"{name}\". Samples: {string.Join(", ", Samples)}.");
        }

        if (!Directory.Exists(SamplesFolder) || PlaybookRepo.IsSymlink(SamplesFolder))
        {
            throw new CliException($"There's no sample incident called \"{name}\". Samples: {string.Join(", ", Samples)}.");
        }

        var folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(SamplesFolder)) + Path.DirectorySeparatorChar;
        var path = Path.GetFullPath(Path.Combine(SamplesFolder, name + ".json"));
        if (!path.StartsWith(folder, StringComparison.Ordinal) || !File.Exists(path))
        {
            throw new CliException($"There's no sample incident called \"{name}\". Samples: {string.Join(", ", Samples)}.");
        }

        if (!PlaybookRepo.TryReadTextSafe(path, out var json, out var readError))
        {
            throw new CliException($"Sample {name}: {readError}");
        }

        return SentinelIncidentParser.TryParse(json, out var incident, out var error) ? incident! : throw new CliException($"Sample {name}: {error}");
    }

    private static void Compare(List<string> problems, string how, IReadOnlyList<string> expected, IEnumerable<PlannedStep> planned)
    {
        var actual = planned.Select(s => s.ActionName).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var wanted = expected.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (!actual.SequenceEqual(wanted))
        {
            problems.Add($"Expected {how}: {Show(wanted)}. It would do: {Show(actual)}.");
        }

        static string Show(List<string> names) => names.Count == 0 ? "nothing" : string.Join(", ", names);
    }

    internal static IncidentContext Build(PlaybookTestIncident t) => new()
    {
        IncidentArmId = ArmId,
        IncidentNumber = 1000,
        CreatedTime = Now,
        // Not the alert's name, so a playbook that decides on the title fails its own test, as it would in Defender.
        Title = "Multi-stage incident",
        Alerts = [.. (t.Products.Count > 0 ? t.Products : [null!]).Select((p, i) => new IncidentAlert($"a1b2c3d4-0001-4000-8000-{i + 1:D12}", t.AlertName, null, p) { Tactics = t.Tactics })],
        Severity = t.Severity,
        ProductNames = t.Products,
        Tactics = t.Tactics,
        Labels = t.Tags,
        Accounts = [.. t.Accounts.Select(a => new AccountEntity(a, null))],
        Hosts = [.. t.Devices.Select(d => new HostEntity(MachineId(d), d))],
        Indicators =
        [
            .. t.Ips.Select(v => new IndicatorEntity(IndicatorType.IpAddress, v)),
            .. t.Domains.Select(v => new IndicatorEntity(IndicatorType.DomainName, v)),
            .. t.Urls.Select(v => new IndicatorEntity(IndicatorType.Url, v)),
            .. t.Files.Select(v => new IndicatorEntity(EntityValidator.IsSha1(v) ? IndicatorType.FileSha1 : IndicatorType.FileSha256, v.ToLowerInvariant())),
        ],
        MailMessages = [.. t.Emails.Select((m, i) => new MailMessageEntity($"00000000-0000-4000-8000-{i + 1:D12}", m.To, m.From, m.Subject, m.Verdict, "Delivered"))],
    };

    /// <summary>
    /// Stand-ins for the things steps act on that aren't on the incident: every account has one suspicious inbox rule and
    /// one risky app consent, no account is protected, and as many people clicked, or opened an attachment, as the test says.
    /// </summary>
    private static IncidentContext Pretend(IncidentContext incident, IReadOnlyDictionary<string, FactValue> given)
    {
        int People(string fact) => given.TryGetValue(fact, out var c) && c.Items.Count == 1
            && int.TryParse(c.Items[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? Math.Clamp(n, 0, 1000) : 0;
        bool Known(string fact) => !given.TryGetValue(fact, out var value) || value.Known;
        var (clicked, opened) = (People("incident.usersWhoClickedCount"), People("incident.usersWhoOpenedCount"));
        return incident with
        {
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = Now,
                Sources = [SourceNames.ProtectedIdentities, SourceNames.InboxRules, SourceNames.OAuthGrants, SourceNames.Email],
                InboxRules = [.. incident.Accounts.Select((a, i) => new InboxRuleFinding(a.TargetId, $"rule{i}", "..", true, true, ["forwards to external address"], "forward to external address"))],
                // Graph names the principal by object ID, and the planner drops a grant that doesn't, so a UPN-only account gets a made-up one.
                OAuthGrants = [.. incident.Accounts.Select((a, i) => new OAuthGrantFinding($"testGrant{i:D8}", "app", "Test app", null, "sp", "graph", "Principal",
                    EntityValidator.IsGuid(a.ObjectId) ? a.ObjectId : $"00000000-0000-4000-8000-{i + 1:D12}", a.Upn, ["Mail.Read"], ["Mail.Read"]))],
                Email = incident.MailMessages.Count == 0 && clicked == 0 && opened == 0 ? null : new EmailEnrichment
                {
                    ClicksChecked = Known("incident.usersWhoClickedCount"),
                    OpensChecked = Known("incident.usersWhoOpenedCount"),
                    Opened = [.. Enumerable.Range(1, opened).Select(i => new AttachmentOpen($"opened{i}@contoso.com", $"ws-{i:D4}", Now))],
                    Clicks = [.. Enumerable.Range(1, clicked).Select(i => new UrlClick($"clicked{i}@contoso.com", "https://bad.example/", "ClickAllowed", ["Phish"], Now, null))],
                },
            },
        };
    }

    private static string MachineId(string name) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..40];

    private sealed class FixedOptions(SoarOptions value) : IOptionsMonitor<SoarOptions>
    {
        public SoarOptions CurrentValue => value;
        public SoarOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<SoarOptions, string?> listener) => null;
    }
}
