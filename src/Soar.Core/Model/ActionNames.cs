namespace Soar.Core.Model;

/// <summary>Action names used in plans, audit rows and per-action switches.</summary>
public static class ActionNames
{
    public const string RevokeSessions = "revoke-sessions";
    public const string DisableUser = "disable-user";
    public const string ConfirmCompromised = "confirm-compromised";
    public const string IsolateDevice = "isolate-device";
    public const string RunAvScan = "run-av-scan";
    public const string CollectPackage = "collect-package";
    public const string BlockIndicator = "block-indicator";
    public const string SoftDeleteEmail = "soft-delete-email";
    public const string ForcePasswordChange = "force-password-change";
    public const string DeleteInboxRule = "delete-inbox-rule";
    public const string RevokeOAuthGrant = "revoke-oauth-grant";
    public const string CloseIncident = "close-incident";
    public const string NotifyTeams = "notify-teams";

    public static IReadOnlyList<string> All { get; } =
    [
        RevokeSessions, DisableUser, ConfirmCompromised, IsolateDevice, RunAvScan, CollectPackage,
        BlockIndicator, SoftDeleteEmail, ForcePasswordChange, DeleteInboxRule, RevokeOAuthGrant,
        CloseIncident, NotifyTeams,
    ];

    /// <summary>
    /// The app-setting key for a per-action switch: <c>isolate-device</c> becomes <c>IsolateDevice</c>,
    /// so the setting is <c>Soar__Actions__IsolateDevice__Enabled</c>.
    /// </summary>
    public static string ToConfigKey(string actionName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actionName);
        return string.Concat(actionName
            .Split('-', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => char.ToUpperInvariant(part[0]) + part[1..]));
    }
}

/// <summary>Playbook types, one per thin Logic App workflow (DESIGN.md 5.2).</summary>
public static class PlaybookTypes
{
    public const string RespondUser = "respond-user";
    public const string RespondDevice = "respond-device";
    public const string RespondEmail = "respond-email";
    public const string RespondIoc = "respond-ioc";
    public const string RespondInboxRule = "respond-inbox-rule";
    public const string RespondOAuthConsent = "respond-oauth-consent";
    public const string Notify = "notify";

    public static IReadOnlySet<string> All { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        RespondUser, RespondDevice, RespondEmail, RespondIoc, RespondInboxRule, RespondOAuthConsent, Notify,
    };

    public static bool IsKnown(string? playbookType) => playbookType is not null && All.Contains(playbookType);
}

/// <summary>Quick-win keys (DESIGN.md 7), as used in <c>quickWins</c> in soar.config.json.</summary>
public static class QuickWins
{
    public const string Phishing = "phishing";
    public const string EnrichmentComment = "enrichmentComment";
    public const string SeverityNotify = "severityNotify";
    public const string DeviceMalware = "deviceMalware";
    public const string RiskySignIn = "riskySignIn";
    public const string InboxRules = "inboxRules";
    public const string BreakGlassPage = "breakGlassPage";
    public const string PrivilegedRoleOutsidePim = "privilegedRoleOutsidePim";
    public const string RiskyOAuthConsent = "riskyOAuthConsent";
    public const string NoiseReduction = "noiseReduction";
    public const string WeeklyReport = "weeklyReport";

    public static IReadOnlyList<string> All { get; } =
    [
        Phishing, EnrichmentComment, SeverityNotify, DeviceMalware, RiskySignIn, InboxRules,
        BreakGlassPage, PrivilegedRoleOutsidePim, RiskyOAuthConsent, NoiseReduction, WeeklyReport,
    ];

    /// <summary>The quick win that gates each response playbook. Playbooks not listed aren't gated.</summary>
    public static string? ForPlaybook(string playbook) => playbook switch
    {
        PlaybookTypes.RespondEmail => Phishing,
        PlaybookTypes.RespondDevice => DeviceMalware,
        PlaybookTypes.RespondUser => RiskySignIn,
        PlaybookTypes.RespondInboxRule => InboxRules,
        PlaybookTypes.RespondOAuthConsent => RiskyOAuthConsent,
        _ => null,
    };
}

/// <summary>Incident labels: set by the kit's analytics rules (input) or written by the kit (output).</summary>
public static class IncidentLabels
{
    public const string BreakGlass = "soar-breakglass";
    public const string PrivilegedRole = "soar-privileged-role";
    public const string OAuthConsent = "soar-oauth-consent";

    public const string Clean = "soar-clean";
    public const string Duplicate = "soar-duplicate";
    public const string WouldClose = "soar-would-close";
}
