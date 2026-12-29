using Soar.Core.Model;

namespace Soar.Core.Options;

/// <summary>
/// Bound from the <c>Soar</c> configuration section (app settings <c>Soar__*</c>).
/// Client-specific values come from <c>clients/&lt;name&gt;/soar.config.json</c> at deploy time.
/// </summary>
public sealed class SoarOptions
{
    public const string SectionName = "Soar";

    /// <summary>Kill switch. Defaults to DryRun so a missing setting can never enable enforcement.</summary>
    public SoarMode Mode { get; set; } = SoarMode.DryRun;

    /// <summary>The client's Entra tenant ID. Callers from any other tenant are rejected.</summary>
    public string TenantId { get; set; } = "";

    /// <summary>Per-action switches, keyed by <see cref="ActionNames.ToConfigKey"/> (for example <c>IsolateDevice</c>).</summary>
    public Dictionary<string, ActionSwitch> Actions { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public ProtectedIdentityOptions ProtectedIdentities { get; set; } = new();
    public ProtectedDeviceOptions ProtectedDevices { get; set; } = new();
    public AllowlistOptions Allowlist { get; set; } = new();
    public ApprovalOptions Approvals { get; set; } = new();
    public OnCallOptions OnCall { get; set; } = new();
    public PilotOptions Pilot { get; set; } = new();
    public FanOutOptions FanOut { get; set; } = new();
    public IndicatorOptions Indicators { get; set; } = new();
    public CallerOptions Callers { get; set; } = new();

    /// <summary>Quick-win toggles keyed by <see cref="Model.QuickWins"/>. Missing means on.</summary>
    public Dictionary<string, bool> QuickWins { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public LicenceOptions Licences { get; set; } = new();
    public BusinessHoursOptions BusinessHours { get; set; } = new();
    public NoiseReductionOptions NoiseReduction { get; set; } = new();
    public PhishingOptions Phishing { get; set; } = new();
    public EnrichmentOptions Enrichment { get; set; } = new();
    public ReportOptions Report { get; set; } = new();

    public bool IsActionEnabled(string actionName) =>
        string.IsNullOrEmpty(actionName)
        || Actions is null
        || !Actions.TryGetValue(ActionNames.ToConfigKey(actionName), out var sw)
        || sw is null
        || sw.Enabled;

    public bool IsQuickWinEnabled(string key) =>
        string.IsNullOrEmpty(key)
        || QuickWins is null
        || !QuickWins.TryGetValue(key, out var enabled)
        || enabled;
}

/// <summary>Who actions are limited to while a client is trying the kit out (DESIGN.md 13.1). Empty: everyone.</summary>
public sealed class PilotOptions
{
    /// <summary>Entra group of the people in the pilot.</summary>
    public string UserGroupId { get; set; } = "";

    /// <summary>Defender tag of the devices in the pilot.</summary>
    public string DeviceTag { get; set; } = "";

    /// <summary>Either one limits everything: with only a group, no device is in the pilot.</summary>
    public bool IsOn => !string.IsNullOrWhiteSpace(UserGroupId) || !string.IsNullOrWhiteSpace(DeviceTag);
}

/// <summary>Licence flags (DESIGN.md 12). Defaults assume full E5 so nothing is silently skipped.</summary>
public sealed class LicenceOptions
{
    public int DefenderForOffice365Plan { get; set; } = 2;
    public int DefenderForEndpointPlan { get; set; } = 2;
    public bool EntraIdP2 { get; set; } = true;
    public bool DefenderForCloudApps { get; set; } = true;
    public bool WorkloadIdPremium { get; set; }
}

/// <summary>When Medium incidents get a Teams card (DESIGN.md 7.3).</summary>
public sealed class BusinessHoursOptions
{
    /// <summary>IANA ("Australia/Sydney") or Windows ("AUS Eastern Standard Time") time zone ID.</summary>
    public string TimeZone { get; set; } = "UTC";

    public TimeSpan Start { get; set; } = TimeSpan.FromHours(8);
    public TimeSpan End { get; set; } = TimeSpan.FromHours(18);

    /// <summary>
    /// Working days. Empty means Monday to Friday. (Empty by default because configuration binding appends
    /// to a list rather than replacing it, so a non-empty default couldn't be narrowed.)
    /// </summary>
    public List<DayOfWeek> Days { get; set; } = [];

    private static readonly DayOfWeek[] Weekdays =
        [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday];

    /// <summary>
    /// Whether <paramref name="utcNow"/> falls inside business hours. An unknown time zone or invalid window
    /// counts as inside, so a config mistake sends a card rather than hiding one.
    /// </summary>
    public bool IsWithin(DateTimeOffset utcNow)
    {
        if (string.IsNullOrWhiteSpace(TimeZone)
            || !TimeZoneInfo.TryFindSystemTimeZoneById(TimeZone, out var zone)
            || Start < TimeSpan.Zero
            || End <= Start
            || End > TimeSpan.FromHours(24))
        {
            return true;
        }

        var local = TimeZoneInfo.ConvertTime(utcNow, zone);
        var days = Days is { Count: > 0 } ? (IReadOnlyCollection<DayOfWeek>)Days : Weekdays;
        return days.Contains(local.DayOfWeek) && local.TimeOfDay >= Start && local.TimeOfDay < End;
    }
}

/// <summary>Quick win 7.10.</summary>
public sealed class NoiseReductionOptions
{
    public List<KnownBenignRule> KnownBenign { get; set; } = [];

    /// <summary>The same alerts and a shared entity within this window is treated as a duplicate.</summary>
    public TimeSpan DuplicateWindow { get; set; } = TimeSpan.FromHours(24);

    /// <summary>A new rule only comments "would have closed" for this long after <see cref="KnownBenignRule.AddedOn"/>.</summary>
    public TimeSpan DefaultDryRunPeriod { get; set; } = TimeSpan.FromDays(14);
}

public sealed class KnownBenignRule
{
    public string Name { get; set; } = "";

    /// <summary>
    /// Glob over the alert's name or its analytics rule's name, for example <c>Nessus scan from *</c>. Every alert on
    /// the incident must match one rule, so a real alert merged into a noisy incident keeps it open.
    /// </summary>
    public string AlertNamePattern { get; set; } = "";

    /// <summary>The setting's old name. Still read, and compared with alert names too.</summary>
    public string TitlePattern { get; set; } = "";

    public string Pattern => string.IsNullOrWhiteSpace(AlertNamePattern) ? TitlePattern : AlertNamePattern;

    /// <summary>
    /// Whether this rule explains everything on the incident. Never true when some alerts weren't listed. An incident
    /// with no alerts at all was made by hand, and its title is the name its author gave it.
    /// </summary>
    public bool Explains(Model.IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        if (string.IsNullOrWhiteSpace(Pattern) || !incident.AllAlertsListed)
        {
            return false;
        }

        return incident.Alerts.Count == 0
            ? incident.Title is not null && Guards.Glob.IsMatch(incident.Title, Pattern)
            : incident.Alerts.All(a => (a.Name is not null && Guards.Glob.IsMatch(a.Name, Pattern)) || (a.RuleName is { } rule && Guards.Glob.IsMatch(rule, Pattern)));
    }

    /// <summary>Named owner (DESIGN.md 7.10: every rule needs one).</summary>
    public string Owner { get; set; } = "";

    /// <summary>After this date the rule stops closing incidents until it's reviewed.</summary>
    public DateTimeOffset? ReviewBy { get; set; }

    /// <summary>When the rule was added. Starts the default DryRun period.</summary>
    public DateTimeOffset? AddedOn { get; set; }

    /// <summary>Overrides the default DryRun period: comment only until this date.</summary>
    public DateTimeOffset? DryRunUntil { get; set; }

    /// <summary>Whether the rule may close now, or only comment "would have closed".</summary>
    public bool IsInDryRun(DateTimeOffset now, TimeSpan defaultPeriod)
    {
        if (DryRunUntil is { } until)
        {
            return now < until;
        }

        if (AddedOn is not { } added)
        {
            return true;
        }

        var period = defaultPeriod < TimeSpan.Zero ? TimeSpan.Zero : defaultPeriod;
        return period >= DateTimeOffset.MaxValue - added || now < added + period;
    }

    public bool IsExpired(DateTimeOffset now) => ReviewBy is not { } review || now > review;
}

/// <summary>Quick win 7.1 options.</summary>
public sealed class PhishingOptions
{
    /// <summary>Look-back for copies and near copies.</summary>
    public TimeSpan CopySearchWindow { get; set; } = TimeSpan.FromDays(7);

    private int _maxCopies = 200;

    /// <summary>Most copies acted on per incident. Beyond this the soft delete needs approval.</summary>
    public int MaxCopies
    {
        get => _maxCopies;
        set => _maxCopies = Math.Clamp(value, 0, 10_000);
    }

    /// <summary>
    /// Plan <c>force-password-change</c> for users who clicked. For clients without a risk-based
    /// Conditional Access policy (DESIGN.md 7.1 step 6).
    /// </summary>
    public bool ForcePasswordChangeWithoutRiskPolicy { get; set; }

    /// <summary>
    /// Close a report as FalsePositive when nothing was found against the mail (DESIGN.md 7.1 step 4, C30). Off: a phish from a
    /// new domain passes every check there is, and somebody reported this one because Defender let it through.
    /// </summary>
    public bool CloseClean { get; set; }
}

/// <summary>Enrichment sources (DESIGN.md 5.4).</summary>
public sealed class EnrichmentOptions
{
    /// <summary>Advanced Hunting sign-in table. DESIGN.md 19: AADSignInEventsBeta vs EntraIdSignInEvents.</summary>
    public string SignInTable { get; set; } = "EntraIdSignInEvents";

    public TimeSpan SignInLookback { get; set; } = TimeSpan.FromDays(7);
    public TimeSpan RelatedIncidentLookback { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Address ranges of the client's full-tunnel VPN. Isolating a device on one cuts the VPN and with it Defender, so the
    /// approval card warns about it (DESIGN.md 6.3).
    /// </summary>
    public List<string> VpnRanges { get; set; } = [];

    private int _maxEntities = 10;

    /// <summary>Most users and devices enriched per incident.</summary>
    public int MaxEntities
    {
        get => _maxEntities;
        set => _maxEntities = Math.Clamp(value, 1, 500);
    }
}

/// <summary>Who has to hear about a priority card, day or night (DESIGN.md 7.7).</summary>
public sealed class OnCallOptions
{
    /// <summary>
    /// Priority cards are also emailed here. The email has a connection of its own and goes out even when the Teams post
    /// fails, so an expired Teams connection doesn't keep a break-glass sign-in quiet.
    /// </summary>
    public List<string> EmailTo { get; set; } = [];
}

/// <summary>Quick win 7.11.</summary>
public sealed class ReportOptions
{
    /// <summary>NCRONTAB in UTC, read by the timer trigger as <c>%Soar:Report:Schedule%</c>. Default Sunday 22:00 UTC (Monday 08:00 AEST).</summary>
    public string Schedule { get; set; } = "0 0 22 * * 0";

    /// <summary>Also email the report to these addresses (sent by the post-card workflow).</summary>
    public List<string> EmailTo { get; set; } = [];
}

public sealed class ActionSwitch
{
    public bool Enabled { get; set; } = true;
}

public sealed class ProtectedIdentityOptions
{
    /// <summary>Object ID of <c>SOAR-Protected-Identities</c>. Required: user actions fail closed without it.</summary>
    public string GroupId { get; set; } = "";

    /// <summary>
    /// Role template IDs that make a user protected (active or eligible). Defaults to the highly
    /// privileged built-in roles. Configured IDs are added to the defaults, never replace them.
    /// </summary>
    public List<string> RoleTemplateIds { get; set; } = [.. DefaultProtectedRoles.All];

    /// <summary>UPN glob patterns, for example <c>breakglass*@*</c> or <c>*-admin@*</c>. Case-insensitive.</summary>
    public List<string> UpnPatterns { get; set; } = [];
}

/// <summary>Built-in Entra role template IDs (stable across tenants).</summary>
public static class DefaultProtectedRoles
{
    public const string GlobalAdministrator = "62e90394-69f5-4237-9190-012177145e10";
    public const string PrivilegedRoleAdministrator = "e8611ab8-c189-46e8-94e1-60213ab1f814";
    public const string PrivilegedAuthenticationAdministrator = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13";
    public const string SecurityAdministrator = "194ae4cb-b126-40b2-bd5b-6091b380977d";
    public const string ExchangeAdministrator = "29232cdf-9323-42fd-ade2-1d097af3e4de";
    public const string SharePointAdministrator = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c";
    public const string UserAdministrator = "fe930be7-5e62-47db-91af-98c3a49a38b1";
    public const string ApplicationAdministrator = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3";
    public const string CloudApplicationAdministrator = "158c047a-c907-4556-b7ef-446551a6b5f7";
    public const string ConditionalAccessAdministrator = "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9";
    public const string AuthenticationAdministrator = "c4e39bd9-1100-46d3-8c65-fb160da0071f";
    public const string IntuneAdministrator = "3a2c62db-5318-420d-8d74-23affee5d9d5";

    public static IReadOnlyList<string> All { get; } =
    [
        GlobalAdministrator, PrivilegedRoleAdministrator, PrivilegedAuthenticationAdministrator,
        SecurityAdministrator, ExchangeAdministrator, SharePointAdministrator, UserAdministrator,
        ApplicationAdministrator, CloudApplicationAdministrator, ConditionalAccessAdministrator,
        AuthenticationAdministrator, IntuneAdministrator,
    ];

    /// <summary>
    /// Held by the account Entra Connect syncs the directory with. It isn't an administrator, so it's not in <see cref="All"/>,
    /// which the alert on role assignments uses too. But the admin centre shows it as an ordinary user, and disabling it, or
    /// asking it for a new password, stops sync for everybody.
    /// </summary>
    public const string DirectorySynchronizationAccounts = "d29b2b05-8046-44ba-8758-1e26182fcf32";

    /// <summary>A newer role for the same account, which Microsoft hasn't documented. Seen in tenants since 2025.</summary>
    public const string OnPremisesDirectorySyncAccount = "a92aed5d-d78a-4d16-b381-09adb37eb3b0";
}

public sealed class ProtectedDeviceOptions
{
    /// <summary>MDE machine tags that block device actions.</summary>
    public List<string> Tags { get; set; } = ["soar-no-isolate"];

    /// <summary>MDE device group names (<c>rbacGroupName</c>) that block device actions.</summary>
    public List<string> DeviceGroups { get; set; } = [];

    /// <summary>Named devices: MDE machine IDs or computer DNS names.</summary>
    public List<string> Devices { get; set; } = [];
}

public sealed class AllowlistOptions
{
    /// <summary>Domains never blocked. A domain also covers its subdomains.</summary>
    public List<string> Domains { get; set; } = [];

    /// <summary>IP addresses or CIDR ranges never blocked.</summary>
    public List<string> IpRanges { get; set; } = [];

    /// <summary>File hashes never blocked.</summary>
    public List<string> FileHashes { get; set; } = [];
}

public sealed class ApprovalOptions
{
    /// <summary>Object ID of <c>SOAR-Approvers</c>. Required: approvals are rejected without it.</summary>
    public string ApproverGroupId { get; set; } = "";

    public TimeSpan HighSeverityTimeout { get; set; } = TimeSpan.FromMinutes(30);
    public TimeSpan DefaultTimeout { get; set; } = TimeSpan.FromHours(4);

    public TimeSpan TimeoutFor(IncidentSeverity severity)
    {
        var timeout = severity == IncidentSeverity.High ? HighSeverityTimeout : DefaultTimeout;
        return timeout > TimeSpan.Zero
            ? timeout
            : severity == IncidentSeverity.High ? TimeSpan.FromMinutes(30) : TimeSpan.FromHours(4);
    }
}

/// <summary>DESIGN.md 9.6: beyond these counts every action on that kind of target needs approval.</summary>
public sealed class FanOutOptions
{
    private int _maxUsers = 5;
    private int _maxDevices = 10;
    private int _maxIndicators = 20;

    public int MaxUsers
    {
        get => _maxUsers;
        set => _maxUsers = Math.Max(0, value);
    }

    public int MaxDevices
    {
        get => _maxDevices;
        set => _maxDevices = Math.Max(0, value);
    }

    public int MaxIndicators
    {
        get => _maxIndicators;
        set => _maxIndicators = Math.Max(0, value);
    }
}

public sealed class IndicatorOptions
{
    private int _expiryDays = 30;

    public int ExpiryDays
    {
        get => _expiryDays;
        set => _expiryDays = Math.Clamp(value, 1, 365);
    }
}

/// <summary>Who may call the HTTP triggers (DESIGN.md 10.4, code-level check behind Easy Auth).</summary>
public sealed class CallerOptions
{
    /// <summary>Application (client) IDs allowed in the token's <c>azp</c>/<c>appid</c> claim.</summary>
    public List<string> AllowedAppIds { get; set; } = [];

    /// <summary>App role the caller's token must carry.</summary>
    public string RequiredRole { get; set; } = "Responder.Invoke";

    /// <summary>
    /// ARM resource ID of the Sentinel workspace this deployment serves (set by <c>infra/main.bicep</c>).
    /// When set, incidents from any other workspace are refused (threat model R2). Empty accepts any valid workspace.
    /// </summary>
    public string AllowedWorkspaceResourceId { get; set; } = "";

    /// <summary>
    /// Skip the caller check for local replay. Only honoured when the Functions host environment is
    /// Development; ignored everywhere else.
    /// </summary>
    public bool AllowUnauthenticatedLocal { get; set; }
}
