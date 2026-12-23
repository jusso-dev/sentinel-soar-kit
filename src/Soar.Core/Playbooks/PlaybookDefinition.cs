using Soar.Core.Model;

namespace Soar.Core.Playbooks;

/// <summary>A playbook written in JSON (docs/playbooks.md). Immutable, and only ever built by <see cref="PlaybookReader"/>.</summary>
public sealed record PlaybookDefinition
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public string Description { get; init; } = "";
    public string Owner { get; init; } = "";
    public required PlaybookTrigger Trigger { get; init; }
    public IReadOnlyList<PlaybookLookup> Lookups { get; init; } = [];
    public required IReadOnlyList<PlaybookStep> Steps { get; init; }

    /// <summary>Beyond this many runs in a clock hour, automatic steps ask for approval instead.</summary>
    public int MaxRunsPerHour { get; init; } = DefaultMaxRunsPerHour;

    /// <summary>How long approvers have. Null means the client's setting for the incident's severity.</summary>
    public TimeSpan? ApprovalTimeout { get; init; }

    public IReadOnlyList<PlaybookTest> Tests { get; init; } = [];

    public const int DefaultMaxRunsPerHour = 25;
}

/// <summary>Which incidents a playbook runs for. Every filled-in field must match; within a field, any one value is enough.</summary>
public sealed record PlaybookTrigger
{
    public bool EveryIncident { get; init; }
    public IReadOnlyList<string> TitleContains { get; init; } = [];
    public IReadOnlyList<IncidentSeverity> Severity { get; init; } = [];
    public IReadOnlyList<string> Products { get; init; } = [];
    public IReadOnlyList<string> Tactics { get; init; } = [];

    /// <summary>The exception to "any one value": the incident must have all of these.</summary>
    public IReadOnlyList<string> MustHave { get; init; } = [];
    public IReadOnlyList<string> Tagged { get; init; } = [];
    public IReadOnlyList<string> NotTagged { get; init; } = [];

    public static IReadOnlyList<string> EntityNames { get; } = ["account", "device", "ip", "domain", "url", "file", "email", "app"];

    public bool Matches(IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        return Any(TitleContains, t => incident.Title.Contains(t, StringComparison.OrdinalIgnoreCase))
            && Any(Severity, s => s == incident.Severity)
            && Any(Products, p => incident.ProductNames.Any(i => ProductNames.Same(p, i)))
            && Any(Tactics, t => incident.Tactics.Contains(t, StringComparer.OrdinalIgnoreCase))
            && Any(Tagged, t => incident.Labels.Contains(t, StringComparer.OrdinalIgnoreCase))
            && !NotTagged.Any(t => incident.Labels.Contains(t, StringComparer.OrdinalIgnoreCase))
            && MustHave.All(e => Has(incident, e));
    }

    private static bool Any<T>(IReadOnlyList<T> wanted, Func<T, bool> matches) => wanted.Count == 0 || wanted.Any(matches);

    private static bool Has(IncidentContext incident, string entity) => entity switch
    {
        "account" => incident.Accounts.Count > 0,
        "device" => incident.Hosts.Count > 0,
        "ip" => incident.Indicators.Any(i => i.Type == IndicatorType.IpAddress),
        "domain" => incident.Indicators.Any(i => i.Type == IndicatorType.DomainName),
        "url" => incident.Indicators.Any(i => i.Type == IndicatorType.Url),
        "file" => incident.Indicators.Any(i => PlaybookFacts.IndicatorTypeName(i.Type) == "file"),
        "email" => incident.MailMessages.Count > 0,
        "app" => incident.Applications.Count > 0,
        _ => false,
    };
}

public enum LookupSource
{
    /// <summary>Defender Advanced Hunting.</summary>
    Defender,

    /// <summary>The client's Sentinel workspace.</summary>
    Sentinel,
}

/// <summary>A read-only KQL query whose result later steps can use.</summary>
public sealed record PlaybookLookup(string Name, LookupSource Source, string Query, TimeSpan Lookback, bool Show);

public enum StepApproval
{
    Automatic,
    Required,
}

public enum WhenUnknown
{
    /// <summary>Don't run the step, and say why in the incident comment.</summary>
    Skip,

    /// <summary>Put the step on the approval card, so a person decides.</summary>
    Ask,
}

public sealed record PlaybookStep(
    string Do,
    PlaybookTarget To,
    PlaybookCondition? When,
    StepApproval Approval,
    WhenUnknown IfUnknown,
    string Because,
    IReadOnlyDictionary<string, IReadOnlyList<string>> With);

/// <summary>A playbook's own test: an incident, any facts to pretend, and what should happen.</summary>
public sealed record PlaybookTest(
    string Name,
    string? Sample,
    PlaybookTestIncident? Incident,
    IReadOnlyDictionary<string, FactValue> Given,
    bool Runs,
    IReadOnlyList<string> Automatic,
    IReadOnlyList<string> Approval);

public sealed record PlaybookTestIncident
{
    public string Title { get; init; } = "";
    public IncidentSeverity Severity { get; init; } = IncidentSeverity.Medium;
    public IReadOnlyList<string> Products { get; init; } = [];
    public IReadOnlyList<string> Tactics { get; init; } = [];
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<string> Accounts { get; init; } = [];
    public IReadOnlyList<string> Devices { get; init; } = [];
    public IReadOnlyList<string> Ips { get; init; } = [];
    public IReadOnlyList<string> Domains { get; init; } = [];
    public IReadOnlyList<string> Urls { get; init; } = [];
    public IReadOnlyList<string> Files { get; init; } = [];
    public IReadOnlyList<PlaybookTestEmail> Emails { get; init; } = [];
}

public sealed record PlaybookTestEmail(string From, string To, string Subject, IReadOnlyList<string> Verdict);
