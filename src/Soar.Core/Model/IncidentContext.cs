using System.Text.Json.Serialization;

namespace Soar.Core.Model;

/// <summary>
/// Everything the responder knows about one incident. Built from the (untrusted) Logic App trigger
/// payload by <see cref="Parsing.SentinelIncidentParser"/>; every entity value has been validated.
/// </summary>
public sealed record IncidentContext
{
    public required string IncidentArmId { get; init; }
    public int? IncidentNumber { get; init; }

    /// <summary>When Sentinel created the incident (<c>createdTimeUtc</c>), if the payload has it.</summary>
    public DateTimeOffset? CreatedTime { get; init; }

    /// <summary>For showing to people only. Defender renames incidents, so never decide on this: use <see cref="Alerts"/>.</summary>
    public string Title { get; init; } = "";
    public IncidentSeverity Severity { get; init; }

    /// <summary>New, Active or Closed when the run started. Null if the payload didn't say, and in runs from before this was kept.</summary>
    public string? Status { get; init; }
    public IReadOnlyList<string> ProductNames { get; init; } = [];
    public IReadOnlyList<string> Labels { get; init; } = [];

    /// <summary>The alerts on the incident, as the trigger payload listed them.</summary>
    public IReadOnlyList<IncidentAlert> Alerts { get; init; } = [];

    /// <summary>How many alerts Sentinel says there are (<c>alertsCount</c>), if the payload has it.</summary>
    public int? AlertCount { get; init; }

    /// <summary>The payload listed every alert. False also when it listed none and didn't say there were none.</summary>
    [JsonIgnore]
    public bool AllAlertsListed => AlertCount is { } count ? Alerts.Count >= count : Alerts.Count > 0;

    /// <summary>
    /// The alerts' names, for matching. An incident somebody made by hand has no alerts, so its title is the only
    /// name there is.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyList<string> AlertKinds =>
        Alerts.Count > 0 ? [.. Alerts.Select(a => a.Kind).Distinct(StringComparer.OrdinalIgnoreCase)] : Title.Length > 0 ? [Title] : [];

    /// <summary>Which of the alerts this run is about. Null means all of them.</summary>
    public AlertFocus? Focus { get; init; }

    /// <summary>MITRE ATT&amp;CK tactics on the incident, as Sentinel names them (for example <c>CredentialAccess</c>).</summary>
    public IReadOnlyList<string> Tactics { get; init; } = [];
    public IReadOnlyList<AccountEntity> Accounts { get; init; } = [];

    /// <summary>Whose mailboxes the alerts name. Often the victims, so they aren't accounts to act on: see <see cref="Parsing.MailboxOwners"/>.</summary>
    public IReadOnlyList<AccountEntity> Mailboxes { get; init; } = [];
    public IReadOnlyList<HostEntity> Hosts { get; init; } = [];
    public IReadOnlyList<IndicatorEntity> Indicators { get; init; } = [];
    public IReadOnlyList<MailMessageEntity> MailMessages { get; init; } = [];
    public IReadOnlyList<ApplicationEntity> Applications { get; init; } = [];

    /// <summary>Link to the incident (Defender portal preferred). Validated to a Microsoft portal host.</summary>
    public string? IncidentUrl { get; init; }

    /// <summary>Filled in by the enrichment sources during planning. Null before enrichment.</summary>
    public IncidentEnrichment? Enrichment { get; init; }

    /// <summary>Entities dropped because they failed validation, as "Kind: reason". Shown in the incident comment.</summary>
    public IReadOnlyList<string> RejectedEntities { get; init; } = [];

    /// <summary>
    /// False when an address, link or hash on the incident couldn't be read, so nobody has looked it up. A kind of hash the kit
    /// doesn't use is no gap: the same file has another one beside it.
    /// </summary>
    [JsonIgnore]
    public bool AllIndicatorsRead => !RejectedEntities.Any(r => r.StartsWith("RelatedEntities:", StringComparison.Ordinal)
        || Enum.GetNames<IndicatorType>().Any(kind => r.StartsWith(kind + ":", StringComparison.Ordinal)));
}
