using Soar.Core.Model;

namespace Soar.Core.Abstractions;

public sealed record DirectoryUser(string Id, string UserPrincipalName, bool AccountEnabled, string? DisplayName = null);

/// <summary>Read side of Entra ID (Graph users, groups, role assignments).</summary>
public interface IUserDirectory
{
    /// <summary>Gets a user by object ID or UPN. Returns null when the user doesn't exist.</summary>
    Task<DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct);

    /// <summary>Transitive group membership check for one group.</summary>
    Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct);

    /// <summary>Role template IDs the user holds, active or eligible.</summary>
    Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct);
}

/// <summary>Write side of Entra ID and ID Protection.</summary>
public interface IIdentityResponseClient
{
    Task RevokeSignInSessionsAsync(string userId, CancellationToken ct);
    Task SetAccountEnabledAsync(string userId, bool enabled, CancellationToken ct);
    Task ConfirmCompromisedAsync(string userId, CancellationToken ct);
    /// <summary>Whether ID Protection has the user as confirmed compromised, by the kit or by an administrator.</summary>
    Task<bool> IsConfirmedCompromisedAsync(string userId, CancellationToken ct);
    Task DismissRiskAsync(string userId, CancellationToken ct);

    /// <summary>PATCH passwordProfile.forceChangePasswordNextSignIn. Needs User-PasswordProfile.ReadWrite.All.</summary>
    Task SetForceChangePasswordAsync(string userId, bool force, CancellationToken ct);
}

public sealed record UserProfile(
    string Id,
    string UserPrincipalName,
    string? DisplayName,
    string? Department,
    string? JobTitle,
    bool AccountEnabled);

/// <summary>Read-only user details for enrichment (DESIGN.md 5.4).</summary>
public interface IUserProfileClient
{
    Task<UserProfile?> GetProfileAsync(string idOrUpn, CancellationToken ct);

    /// <summary>ID Protection risk level (<c>none</c>, <c>low</c>, <c>medium</c>, <c>high</c>), or null when not known.</summary>
    Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct);

    /// <summary>ID Protection's risk detections for the user since <paramref name="since"/>, newest first, without the ones an admin dismissed or confirmed safe.</summary>
    Task<IReadOnlyList<RiskDetection>> ListRiskDetectionsAsync(string userId, DateTimeOffset since, CancellationToken ct);
}

public sealed record DefenderMachine(
    string Id,
    string? ComputerDnsName,
    IReadOnlyList<string> MachineTags,
    string? RbacGroupName,
    string? HealthStatus = null,
    string? RiskScore = null,
    string? LastIpAddress = null,
    string? OsPlatform = null,
    string? ExposureLevel = null)
{
    /// <summary>The addresses of the network adapters that are up, VPN ones included.</summary>
    public IReadOnlyList<string> IpAddresses { get; init; } = [];
}

public sealed record MachineActionResult(string Id, string Status);

/// <summary>How a machine action ended. Any other status means it hasn't yet.</summary>
public static class MachineActionStatuses
{
    public const string Succeeded = "Succeeded";
    public const string Pending = "Pending";
    public const string Cancelled = "Cancelled";
    public static IReadOnlyList<string> DidNotHappen { get; } = ["Failed", "TimeOut", Cancelled];
}

public static class MachineActionTypes
{
    public const string Isolate = "Isolate";
    public const string Unisolate = "Unisolate";
    public const string RunAntiVirusScan = "RunAntiVirusScan";
    public const string CollectInvestigationPackage = "CollectInvestigationPackage";
    public const string RestrictCodeExecution = "RestrictCodeExecution";
    public const string UnrestrictCodeExecution = "UnrestrictCodeExecution";
    public const string StopAndQuarantineFile = "StopAndQuarantineFile";
}

[System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter<IsolationType>))]
public enum IsolationType
{
    Full,
    Selective,
}

public sealed record ExistingIndicator(string Id, string Action, string? Title, string? Description = null);

public sealed record IndicatorSubmission(
    IndicatorType Type,
    string Value,
    string Title,
    string Description,
    DateTimeOffset ExpiresAt,
    bool Remediate);

/// <summary>Defender for Endpoint API (machines, machine actions, indicators).</summary>
public interface IDefenderClient
{
    Task<DefenderMachine?> GetMachineAsync(string machineId, CancellationToken ct);
    Task<bool> HasPendingMachineActionAsync(string machineId, string actionType, CancellationToken ct);

    /// <summary>An action of this type asked for since then with this in its comment. With no mark, anybody's.</summary>
    Task<MachineActionResult?> FindMachineActionAsync(string machineId, string actionType, string mark, DateTimeOffset since, CancellationToken ct);

    /// <summary>How an action the kit submitted is going, or null when Defender doesn't know it.</summary>
    Task<MachineActionResult?> GetMachineActionAsync(string actionId, CancellationToken ct);
    Task<MachineActionResult> IsolateAsync(string machineId, IsolationType type, string comment, CancellationToken ct);
    /// <summary>Calls off an action the device hasn't started on.</summary>
    Task<MachineActionResult> CancelMachineActionAsync(string actionId, string comment, CancellationToken ct);
    Task<MachineActionResult> UnisolateAsync(string machineId, string comment, CancellationToken ct);
    Task<MachineActionResult> RunAntiVirusScanAsync(string machineId, string comment, CancellationToken ct);
    Task<MachineActionResult> CollectInvestigationPackageAsync(string machineId, string comment, CancellationToken ct);
    Task<MachineActionResult> RestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct);
    Task<MachineActionResult> UnrestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct);
    Task<MachineActionResult> StopAndQuarantineFileAsync(string machineId, string sha1, string comment, CancellationToken ct);

    /// <summary>The tenant's own entry for this value, or null. Submitting one that exists replaces it.</summary>
    Task<ExistingIndicator?> FindIndicatorAsync(IndicatorType type, string value, CancellationToken ct);

    /// <summary>Creates a block indicator and returns its ID.</summary>
    Task<string> SubmitIndicatorAsync(IndicatorSubmission indicator, CancellationToken ct);
    /// <summary>False when it wasn't there any more.</summary>
    Task<bool> DeleteIndicatorAsync(string indicatorId, CancellationToken ct);
}

[System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter<EmailRemediationAction>))]
public enum EmailRemediationAction
{
    SoftDelete,
    MoveToInbox,
    MoveToJunk,
    MoveToDeletedItems,
}

/// <summary>An API error that says whether anything can have happened.</summary>
public interface IApiError
{
    /// <summary>The API refused, so nothing was done. After a 5xx, or an answer that can't be read, nobody knows.</summary>
    bool Refused { get; }
}

/// <summary>Graph <c>security/collaboration/analyzedEmails/remediate</c>.</summary>
public interface IEmailRemediationClient
{
    /// <summary>Starts a remediation and returns the tracking ID (or location) Graph gives back, if any.</summary>
    Task<string?> RemediateAsync(
        string networkMessageId,
        IReadOnlyList<string> recipients,
        EmailRemediationAction action,
        string displayName,
        string description,
        CancellationToken ct);
}

/// <summary>The incident as it was when somebody, or a playbook, decided to close it.</summary>
public sealed record AssessedIncident(int Alerts, IncidentSeverity Severity);

/// <summary>What people, or the kit, have made of an incident by now.</summary>
public sealed record IncidentState(string? Status, string? Classification, string? ClassificationComment, IReadOnlyList<string> Labels);

/// <summary>Sentinel incident write-back.</summary>
public interface IIncidentWriter
{
    /// <summary>How every comment starts with which the kit closes an incident.</summary>
    const string ClosedByKit = "SOAR: ";

    Task<IncidentState> GetStateAsync(string incidentArmId, CancellationToken ct);

    Task AddCommentAsync(string incidentArmId, string message, CancellationToken ct);
    Task AddLabelsAsync(string incidentArmId, IReadOnlyCollection<string> labels, CancellationToken ct);

    /// <summary>
    /// Closes the incident with a classification and comment, keeping everything else (ETag retry), unless it has more alerts or a higher severity than <paramref name="assessed"/>: then what was
    /// decided isn't about what's there now. Returns what changed, or null when it's closed.
    /// </summary>
    Task<string?> CloseAsync(string incidentArmId, IncidentClassification classification, string comment, AssessedIncident assessed, CancellationToken ct);

    /// <summary>Adds a task to the incident's checklist. The same <paramref name="taskId"/> updates rather than duplicates it.</summary>
    Task AddTaskAsync(string incidentArmId, Guid taskId, string title, string description, CancellationToken ct);

    /// <summary>Assigns the incident to a user, only if nobody owns it yet. Returns false when it already has an owner.</summary>
    Task<bool> AssignIfUnownedAsync(string incidentArmId, DirectoryUser owner, CancellationToken ct);

    Task SetSeverityAsync(string incidentArmId, IncidentSeverity severity, CancellationToken ct);
}

/// <summary>
/// Runs a KQL query. Queries are built in Core with <see cref="Queries.Kql"/>, which passes every value
/// as a base64 literal, never by concatenation (DESIGN.md 9.6). Rows come back as JSON objects.
/// </summary>
public interface IKqlClient
{
    Task<IReadOnlyList<System.Text.Json.Nodes.JsonObject>> QueryAsync(string query, TimeSpan timespan, CancellationToken ct);
}

/// <summary>Advanced Hunting through Graph <c>security/runHuntingQuery</c> (ThreatHunting.Read.All).</summary>
public interface IHuntingClient : IKqlClient;

/// <summary>Log Analytics: the client's Sentinel workspace (SecurityIncident, SecurityAlert, SoarAudit_CL).</summary>
public interface ISentinelLogsClient : IKqlClient;

public sealed record InboxRule(
    string Id,
    string DisplayName,
    bool IsEnabled,
    IReadOnlyList<string> ForwardTo,
    IReadOnlyList<string> RedirectTo,
    IReadOnlyList<string> ForwardAsAttachmentTo,
    bool Delete,
    bool PermanentDelete,
    bool MarkAsRead,
    string? MoveToFolder,
    IReadOnlyList<string> SubjectContains,
    IReadOnlyList<string> BodyContains,
    IReadOnlyList<string> BodyOrSubjectContains,
    IReadOnlyList<string> SenderContains,
    IReadOnlyList<string> FromAddresses);

/// <summary>Graph inbox rules (DESIGN.md 7.6). List needs MailboxSettings.Read; delete needs MailboxSettings.ReadWrite.</summary>
public interface IMailboxRuleClient
{
    Task<IReadOnlyList<InboxRule>> ListInboxRulesAsync(string userId, CancellationToken ct);

    /// <summary>Display name of a folder, used to spot "move to RSS Feeds or Archive". Null when unknown.</summary>
    Task<string?> GetFolderNameAsync(string userId, string folderId, CancellationToken ct);

    Task DeleteInboxRuleAsync(string userId, string ruleId, CancellationToken ct);
}

public sealed record ServicePrincipalInfo(string Id, string AppId, string? DisplayName, string? Publisher, bool VerifiedPublisher);

public sealed record OAuthGrant(string Id, string ClientId, string ConsentType, string? PrincipalId, string ResourceId, string Scope);

/// <summary>Delegated permission grants (DESIGN.md 7.9). DelegatedPermissionGrant.ReadWrite.All, Application.Read.All.</summary>
public interface IOAuthGrantClient
{
    Task<ServicePrincipalInfo?> GetServicePrincipalByAppIdAsync(string appId, CancellationToken ct);
    Task<IReadOnlyList<OAuthGrant>> ListGrantsForClientAsync(string clientServicePrincipalId, CancellationToken ct);
    Task DeleteGrantAsync(string grantId, CancellationToken ct);

    /// <summary>Re-creates a grant (rollback). Returns the new grant ID.</summary>
    Task<string> CreateGrantAsync(OAuthGrant grant, CancellationToken ct);
}

public sealed record CardEmail(IReadOnlyList<string> To, string Subject, string Html);

/// <summary>Posts a card to the SOC channel through the post-card Logic App workflow.</summary>
/// <summary>Teams refused the card, and any email that went with it was still sent.</summary>
public sealed class CardNotPostedException : Exception
{
    public CardNotPostedException() { }
    public CardNotPostedException(string message) : base(message) { }
    public CardNotPostedException(string message, Exception innerException) : base(message, innerException) { }
}

public interface INotificationClient
{
    /// <exception cref="CardNotPostedException">Only the Teams post failed.</exception>
    Task PostCardAsync(System.Text.Json.Nodes.JsonObject card, bool priority, CardEmail? email, CancellationToken ct);
}

/// <summary>KQL lookup against <c>ThreatIntelIndicators</c> (DESIGN.md 5.4).</summary>
public interface IThreatIntelLookup
{
    /// <summary>Returns the subset of <paramref name="values"/> with an active TI match.</summary>
    Task<IReadOnlySet<string>> FindMatchesAsync(IReadOnlyCollection<string> values, CancellationToken ct);
}
