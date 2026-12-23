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
    public string Title { get; init; } = "";
    public IncidentSeverity Severity { get; init; }
    public IReadOnlyList<string> ProductNames { get; init; } = [];
    public IReadOnlyList<string> Labels { get; init; } = [];

    /// <summary>MITRE ATT&amp;CK tactics on the incident, as Sentinel names them (for example <c>CredentialAccess</c>).</summary>
    public IReadOnlyList<string> Tactics { get; init; } = [];
    public IReadOnlyList<AccountEntity> Accounts { get; init; } = [];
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
}
