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
    public const string RestrictAppExecution = "restrict-app-execution";
    public const string QuarantineFile = "quarantine-file";
    public const string AddIncidentTask = "add-incident-task";
    public const string TagIncident = "tag-incident";
    public const string AssignIncident = "assign-incident";
    public const string SetIncidentSeverity = "set-incident-severity";

    public static IReadOnlyList<string> All { get; } =
    [
        RevokeSessions, DisableUser, ConfirmCompromised, IsolateDevice, RunAvScan, CollectPackage,
        BlockIndicator, SoftDeleteEmail, ForcePasswordChange, DeleteInboxRule, RevokeOAuthGrant,
        CloseIncident, NotifyTeams, RestrictAppExecution, QuarantineFile, AddIncidentTask, TagIncident,
        AssignIncident, SetIncidentSeverity,
    ];

    /// <summary>Actions that only tell people something or update the incident. They contain nothing, so they don't count as a response.</summary>
    public static IReadOnlyList<string> NotAResponse { get; } = [NotifyTeams, AddIncidentTask, TagIncident, AssignIncident, SetIncidentSeverity];

    /// <summary>
    /// Containment that Defender accepts first and carries out later, so the workflow checks that it happened. A scan or an
    /// investigation package contains nothing, and can take hours. Implemented by <see cref="Actions.IConfirmableAction"/>.
    /// </summary>
    public static IReadOnlyList<string> Confirmed { get; } = [IsolateDevice, RestrictAppExecution, QuarantineFile];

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

    /// <summary>
    /// Route for JSON playbooks: the responder checks the incident against every playbook this client has
    /// switched on and starts one run per match (docs/playbooks.md). Not a playbook itself.
    /// </summary>
    public const string RespondPlaybooks = "respond-playbooks";

    /// <summary>
    /// Undoes what the kit did on one incident, after approval. An analyst runs it by hand from the incident
    /// page (Run playbook); no automation rule calls it.
    /// </summary>
    public const string RespondUndo = "respond-undo";

    /// <summary>The playbooks written in C# (<see cref="Decisions.DecisionEngine"/>).</summary>
    public static IReadOnlySet<string> All { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        RespondUser, RespondDevice, RespondEmail, RespondIoc, RespondInboxRule, RespondOAuthConsent, Notify,
    };

    public static bool IsKnown(string? playbookType) => playbookType is not null && All.Contains(playbookType);

    /// <summary>Names a JSON playbook can't use as its ID.</summary>
    public static bool IsReserved(string? id) =>
        id is not null && (IsKnown(id) || id.StartsWith("respond-", StringComparison.Ordinal) || id is "rollback" or "catalog");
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

    /// <summary>
    /// The incident is about the kit itself: one of its audit rules raised it (protected target, runaway, failure).
    /// JSON playbooks never run on these. A playbook refused on a protected account would otherwise raise an incident
    /// with that account on it, run on that, be refused again, and so on for good.
    /// </summary>
    public const string RaisedByKit = "soar-audit";

    /// <summary>
    /// Defender puts this on an incident it merged into another one. That incident is closed and empty: its alerts and
    /// tags are on the other, which gets its own update.
    /// </summary>
    public const string MergedAway = "Redirected";

    public const string Clean = "soar-clean";
    public const string Duplicate = "soar-duplicate";
    public const string WouldClose = "soar-would-close";
}

/// <summary>The kit's analytics rules about itself (infra/modules/sentinelAnalyticsRules.bicep). A test checks these match.</summary>
public static class KitAuditRules
{
    private static readonly string[] Names =
    [
        "automation attempted an action on a protected target",
        "runaway automation (disables or isolations)",
        "automated action failed",
    ];

    /// <summary>The display name has a prefix the client can change, so only the end is compared.</summary>
    public static bool Raised(IncidentAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        return !string.IsNullOrEmpty(alert.Kind) && Names.Any(n => alert.Kind.EndsWith(": " + n, StringComparison.OrdinalIgnoreCase));
    }
}
