using System.Text.Json.Serialization;

namespace Soar.Core.Model;

// Enums are serialised as names everywhere (Durable state, HTTP, audit) so stored orchestration
// history stays readable and no serialiser setting can make them disagree.

/// <summary>Global kill switch (DESIGN.md 9.3). Ordered from least to most permissive.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SoarMode>))]
public enum SoarMode
{
    /// <summary>Nothing runs. Actions return <see cref="ActionStatus.Disabled"/>.</summary>
    Off,

    /// <summary>Enrichment, decisions, audit and write-back, but no response API calls.</summary>
    DryRun,

    /// <summary>Every action needs a Teams approval, including ones that are Auto by default.</summary>
    ApprovalOnly,

    /// <summary>Auto actions run; approval-gated actions wait for approval.</summary>
    Enforce,
}

/// <summary>Whether an action may run without a human.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ActionMode>))]
public enum ActionMode
{
    Auto,
    RequiresApproval,

    /// <summary>
    /// A notification (Teams card). Runs in DryRun, ApprovalOnly and Enforce; only Off stops it. It never
    /// changes anything in the tenant, so it doesn't wait for approval.
    /// </summary>
    Notify,
}

[JsonConverter(typeof(JsonStringEnumConverter<TargetKind>))]
public enum TargetKind
{
    User,
    Device,
    Indicator,
    Email,
    Incident,
    Grant,
}

[JsonConverter(typeof(JsonStringEnumConverter<IncidentSeverity>))]
public enum IncidentSeverity
{
    Informational,
    Low,
    Medium,
    High,
}

/// <summary>Indicator types, named as the Defender for Endpoint indicators API names them.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<IndicatorType>))]
public enum IndicatorType
{
    IpAddress,
    DomainName,
    Url,
    FileSha1,
    FileSha256,
    FileMd5,
}

[JsonConverter(typeof(JsonStringEnumConverter<ActionStatus>))]
public enum ActionStatus
{
    Succeeded,
    DryRun,
    Skipped,
    Failed,
    Duplicate,
    Disabled,
}

/// <summary>Sentinel incident classification values used when the kit closes an incident.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<IncidentClassification>))]
public enum IncidentClassification
{
    BenignPositive,
    FalsePositive,
}
