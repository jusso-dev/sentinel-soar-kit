namespace Soar.Core.Model;

/// <summary>
/// Everything the enrichment sources found (DESIGN.md 5.4, 7.2). Microsoft data only (D6). Every source is
/// optional and fails soft: an error adds a note and never blocks the playbook.
/// </summary>
public sealed record IncidentEnrichment
{
    /// <summary>When enrichment ran. The decision engine uses this as "now" so planning stays deterministic.</summary>
    public DateTimeOffset EnrichedAt { get; init; }

    public IReadOnlyList<UserEnrichment> Users { get; init; } = [];
    public IReadOnlyList<SignInSummary> SignIns { get; init; } = [];

    /// <summary>The sign-in names that were looked up. Somebody else having no summary means nobody asked, not that they didn't sign in. Null when not recorded.</summary>
    public IReadOnlyList<string>? SignInsFor { get; init; }
    public IReadOnlyList<DeviceEnrichment> Devices { get; init; } = [];
    public IReadOnlyList<RelatedIncident> RelatedIncidents { get; init; } = [];
    public EmailEnrichment? Email { get; init; }
    public IReadOnlyList<InboxRuleFinding> InboxRules { get; init; } = [];

    /// <summary>Accounts whose inbox rules couldn't all be read. While there are any, "nothing suspicious" isn't known.</summary>
    public IReadOnlyList<string> InboxRulesNotRead { get; init; } = [];
    public IReadOnlyList<OAuthGrantFinding> OAuthGrants { get; init; } = [];
    public IReadOnlyList<FileEnrichment> Files { get; init; } = [];

    /// <summary>
    /// Values that matched <c>ThreatIntelIndicators</c> but aren't incident indicator entities, for example
    /// a phishing sender's address or domain.
    /// </summary>
    public IReadOnlyList<string> ThreatIntelMatches { get; init; } = [];

    /// <summary>
    /// Accounts the protected identity guard didn't clear (protected, or the check couldn't complete).
    /// Noise reduction never closes an incident that has any (DESIGN.md 7.10).
    /// </summary>
    public IReadOnlyList<string> ProtectedAccounts { get; init; } = [];

    /// <summary>Results of a JSON playbook's own KQL lookups (docs/playbooks.md).</summary>
    public IReadOnlyList<LookupResult> Lookups { get; init; } = [];

    /// <summary>Which sources ran, for the comment.</summary>
    public IReadOnlyList<string> Sources { get; init; } = [];

    /// <summary>Soft failures and caveats, for example "Sign-ins unavailable: HttpRequestException".</summary>
    public IReadOnlyList<string> Notes { get; init; } = [];
}

/// <summary>
/// One playbook lookup: how many rows came back, the first row's columns (what <c>lookup.name.Column</c> facts
/// read), and a few rows as text for the incident comment.
/// </summary>
public sealed record LookupResult(string Name, int Rows, IReadOnlyDictionary<string, string> First, IReadOnlyList<string> Samples);

public sealed record UserEnrichment(
    string TargetId,
    string UserPrincipalName,
    string? DisplayName,
    string? Department,
    string? JobTitle,
    bool AccountEnabled,
    string? RiskLevel,
    IReadOnlyList<string> DirectoryRoles)
{
    /// <summary>What ID Protection saw in the last 30 days, newest first. Empty when there was nothing or it couldn't be read, which adds a note.</summary>
    public IReadOnlyList<RiskDetection> RiskDetections { get; init; } = [];

    /// <summary>All distinct detection types seen in the last 30 days before presentation capping. Null when not separately recorded.</summary>
    public IReadOnlyList<string>? AllRiskDetectionTypes { get; init; }
}

/// <summary>One ID Protection risk detection: why a user or a sign-in is thought to be risky.</summary>
/// <param name="Type">Graph's <c>riskEventType</c>, for example <c>anonymizedIPAddress</c>.</param>
/// <param name="State">Graph's <c>riskState</c>, for example <c>atRisk</c> or <c>remediated</c>.</param>
public sealed record RiskDetection(
    string Type,
    string? Level,
    string? State,
    DateTimeOffset? DetectedAt,
    string? Location,
    string? IpAddress);

public sealed record SignInSummary(
    string UserPrincipalName,
    int SignIns,
    int Failures,
    IReadOnlyList<string> Countries,
    IReadOnlyList<string> IpAddresses,
    IReadOnlyList<string> Applications,
    DateTimeOffset? LastSignIn)
{
    /// <summary>True when more distinct applications were seen than <see cref="Applications"/> retains.</summary>
    public bool ApplicationsTruncated { get; init; }
}

public sealed record DeviceEnrichment(
    string MachineId,
    string? ComputerDnsName,
    string? OsPlatform,
    string? RiskScore,
    string? ExposureLevel,
    string? HealthStatus,
    string? DeviceGroup,
    IReadOnlyList<string> Tags)
{
    /// <summary>The device's address inside one of the client's VPN ranges (<c>enrichment.vpnRanges</c>), or null.</summary>
    public string? VpnAddress { get; init; }

    /// <summary>Whether the device's addresses were checked against <c>enrichment.vpnRanges</c> and matched. Null when not checked or no valid address was present.</summary>
    public bool? OnVpn { get; init; }
}

/// <summary>Where else a file on the incident has been in the last 30 days, which is as far back as Advanced Hunting goes.</summary>
public sealed record FileEnrichment(
    string Hash,
    int Devices,
    IReadOnlyList<string> DeviceNames,
    DateTimeOffset? FirstSeen);

public sealed record RelatedIncident(
    string IncidentName,
    int? IncidentNumber,
    string Title,
    string? Severity,
    string? Status,
    DateTimeOffset CreatedTime,
    string? IncidentUrl,
    bool SameAlerts = false,
    IReadOnlyList<string>? SharedEntities = null);

/// <summary>Phishing data from Advanced Hunting (DESIGN.md 7.1 steps 2, 3 and 5).</summary>
public sealed record EmailEnrichment
{
    /// <summary>Copies still in mailboxes: the reported message and near copies.</summary>
    public IReadOnlyList<EmailCopy> Copies { get; init; } = [];

    public IReadOnlyList<UrlClick> Clicks { get; init; } = [];

    /// <summary>False when click follow-up didn't run (licence or error). Then "no clicks" means "unknown".</summary>
    public bool ClicksChecked { get; init; }

    /// <summary>Clicks that didn't say who clicked, so they aren't in <see cref="Clicks"/>. While there are any, "nobody clicked" isn't known.</summary>
    public int UnattributedClicks { get; init; }

    /// <summary>True when there were too many clicks to read them all, so somebody may be missing from <see cref="Clicks"/>.</summary>
    public bool ClicksTruncated { get; init; }

    /// <summary>Every click was read and says who it was. Only then does "nobody clicked" mean that.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool ClicksComplete => ClicksChecked && UnattributedClicks == 0 && !ClicksTruncated;

    /// <summary>True when the search found more copies than the cap, so <see cref="Copies"/> is incomplete.</summary>
    public bool CopiesTruncated { get; init; }

    /// <summary>Emails the search found and couldn't read, so they aren't in <see cref="Copies"/>.</summary>
    public int UnreadCopies { get; init; }

    /// <summary>True when not every link and attachment on the reported messages was checked: too many, not listed yet, or unreadable.</summary>
    public bool ArtefactsTruncated { get; init; }

    /// <summary>Attachments on the reported messages that Defender or threat intelligence flagged.</summary>
    public int FlaggedAttachments { get; init; }

    /// <summary>False when somebody may have opened a flagged attachment and it couldn't be looked for. Then "nobody" means "unknown".</summary>
    public bool OpensChecked { get; init; }

    /// <summary>Devices that have had a flagged attachment, and whose session it was in.</summary>
    public IReadOnlyList<AttachmentOpen> Opened { get; init; } = [];
}

/// <summary>A flagged attachment opened, saved or run on a device. The user is null when the event doesn't name one.</summary>
public sealed record AttachmentOpen(string? UserPrincipalName, string DeviceName, DateTimeOffset? Timestamp);

public sealed record EmailCopy(
    string NetworkMessageId,
    string Recipient,
    string? Sender,
    string? Subject,
    IReadOnlyList<string> Threats,
    string? DeliveryLocation,
    EmailAuthResult Authentication,
    DateTimeOffset? Timestamp,
    bool IsNearCopy)
{
    /// <summary>Same sender and subject as a reported message, which is how one campaign looks in many mailboxes.</summary>
    public bool SameSenderAndSubject { get; init; }

    /// <summary>
    /// Whether a malicious verdict on the reported message says anything about this one. A link domain or an attachment
    /// in common doesn't: a phish that also links to a well-known site, or carries a supplier's logo, shares them with
    /// a lot of ordinary mail, and the attacker chooses which.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool SharesVerdict => !IsNearCopy || SameSenderAndSubject || Threats.Any(Decisions.DecisionEngine.MaliciousThreats.Contains);
}

/// <summary>SPF, DKIM, DMARC and composite authentication from <c>EmailEvents.AuthenticationDetails</c>.</summary>
public sealed record EmailAuthResult(string? Spf, string? Dkim, string? Dmarc, string? CompAuth)
{
    public static EmailAuthResult Unknown { get; } = new(null, null, null, null);

    private static readonly string[] FailValues = ["fail", "softfail", "temperror", "permerror"];

    /// <summary>
    /// True only when there's positive evidence and nothing failed: at least one result explicitly passed,
    /// none is a failure, and composite authentication (when present) is pass. Unknown or all-none is not "passed".
    /// </summary>
    public bool Passed
    {
        get
        {
            string?[] values = [Spf, Dkim, Dmarc, CompAuth];
            var known = values.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => v!.Trim()).ToList();
            return known.Any(v => v.Equals("pass", StringComparison.OrdinalIgnoreCase))
                && !known.Any(v => FailValues.Contains(v, StringComparer.OrdinalIgnoreCase))
                && (string.IsNullOrWhiteSpace(CompAuth) || CompAuth.Trim().Equals("pass", StringComparison.OrdinalIgnoreCase));
        }
    }
}

public sealed record UrlClick(
    string UserPrincipalName,
    string Url,
    string ActionType,
    IReadOnlyList<string> Threats,
    DateTimeOffset Timestamp,
    string? NetworkMessageId)
{
    /// <summary>The <c>ActionType</c> values that let the user reach the URL.</summary>
    public static IReadOnlyList<string> ReachedActions { get; } = ["ClickAllowed", "ClickedThrough", "UrlScanInProgress"];

    /// <summary>
    /// The user chose "Continue anyway" on the Safe Links warning. Defender says so in <c>IsClickedThrough</c>, and the
    /// <c>ActionType</c> of such a click can still be a blocked one.
    /// </summary>
    public bool ClickedThrough { get; init; }

    /// <summary>The user reached the URL (allowed, or clicked through a warning).</summary>
    public bool Reached => ClickedThrough || ReachedActions.Contains(ActionType, StringComparer.OrdinalIgnoreCase);

    /// <summary>For comments: how the user got there.</summary>
    public string Describe() => ClickedThrough ? "went past the warning" : ActionType;
}

public sealed record InboxRuleFinding(
    string UserTarget,
    string RuleId,
    string DisplayName,
    bool IsEnabled,
    bool Suspicious,
    IReadOnlyList<string> Reasons,
    string Summary);

public sealed record OAuthGrantFinding(
    string GrantId,
    string AppId,
    string? AppName,
    string? Publisher,
    string ClientServicePrincipalId,
    string ResourceId,
    string ConsentType,
    string? PrincipalId,
    string? PrincipalUpn,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> HighRiskScopes);
