namespace Soar.Clients;

/// <summary>Bound from <c>Soar:Clients</c>. Endpoints are configurable for sovereign clouds and tests.</summary>
public sealed class ClientOptions
{
    public const string SectionName = "Soar:Clients";

    /// <summary>Client ID of the user-assigned managed identity <c>id-soar-responder</c>. Empty means DefaultAzureCredential (local dev).</summary>
    public string ManagedIdentityClientId { get; set; } = "";

    public Uri GraphBaseUrl { get; set; } = new("https://graph.microsoft.com/v1.0/");
    public string GraphScope { get; set; } = "https://graph.microsoft.com/.default";

    /// <summary>Defender for Endpoint API. Some tenants use a regional host (DESIGN.md 19: to verify for Australia).</summary>
    public Uri DefenderBaseUrl { get; set; } = new("https://api.security.microsoft.com/api/");
    public string DefenderScope { get; set; } = "https://api.securitycenter.microsoft.com/.default";

    public Uri ArmBaseUrl { get; set; } = new("https://management.azure.com/");
    public string ArmScope { get; set; } = "https://management.azure.com/.default";

    /// <summary>Sentinel incidents API version (DESIGN.md 5.6).</summary>
    public string SentinelApiVersion { get; set; } = "2025-09-01";

    /// <summary>Log Analytics workspace ID (GUID) of the client's Sentinel workspace, for the TI lookup.</summary>
    public string SentinelWorkspaceId { get; set; } = "";

    /// <summary>How far back to look in <c>ThreatIntelIndicators</c>.</summary>
    public TimeSpan ThreatIntelLookback { get; set; } = TimeSpan.FromDays(90);

    /// <summary>Data collection endpoint for <c>SoarAudit_CL</c>.</summary>
    public Uri? AuditEndpoint { get; set; }
    public string AuditRuleId { get; set; } = "";
    public string AuditStreamName { get; set; } = "Custom-SoarAudit_CL";

    /// <summary>Table service endpoint of the state storage account, for idempotency.</summary>
    public Uri? StateTableEndpoint { get; set; }
    public string IdempotencyTableName { get; set; } = "SoarIdempotency";

    /// <summary>
    /// Trigger URL of the <c>approval</c> workflow on the Logic App Standard. It carries a SAS signature,
    /// so set it as a Key Vault reference, never as plain text.
    /// </summary>
    public Uri? ApprovalWorkflowUrl { get; set; }

    /// <summary>Trigger URL of the post-card workflow (notify and report cards). SAS: Key Vault reference only.</summary>
    public Uri? PostCardWorkflowUrl { get; set; }

    /// <summary>Public base URL the approval Logic App calls back on (the Function app's private hostname).</summary>
    public Uri? ResponderBaseUrl { get; set; }
}
