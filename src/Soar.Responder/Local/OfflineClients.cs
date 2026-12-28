using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Clients;
using Soar.Core.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Responder.Local;

/// <summary>
/// Stand-in API clients for running the Function host with no tenant (<c>Soar__Clients__Offline=true</c>).
/// Only registered when the host environment is Development. Every call is logged; nothing leaves the machine.
/// Users whose ID or UPN starts with "protected" are in the protected group, and those starting with
/// "approver" are in the approver group, so the guard and approval paths can be exercised.
/// </summary>
internal sealed class OfflineClients(ILogger<OfflineClients> logger, IOptionsMonitor<SoarOptions> options)
    : IUserDirectory, IIdentityResponseClient, IDefenderClient, IEmailRemediationClient, IIncidentWriter, IThreatIntelLookup, IApprovalRequester,
      IUserProfileClient, IMailboxRuleClient, IOAuthGrantClient, IHuntingClient, ISentinelLogsClient, INotificationClient
{
    private int _next;

    public Task<DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct) =>
        Task.FromResult<DirectoryUser?>(new DirectoryUser(idOrUpn, idOrUpn.Contains('@', StringComparison.Ordinal) ? idOrUpn : $"{idOrUpn}@offline.local", true));

    public Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct)
    {
        var config = options.CurrentValue;
        var prefix = string.Equals(groupId, config.Approvals.ApproverGroupId, StringComparison.OrdinalIgnoreCase) ? "approver"
            : string.Equals(groupId, config.ProtectedIdentities.GroupId, StringComparison.OrdinalIgnoreCase) ? "protected"
            : null;
        return Task.FromResult(prefix is not null && userId.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
    }

    public Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyCollection<string>>([]);

    public Task RevokeSignInSessionsAsync(string userId, CancellationToken ct) => Log("revokeSignInSessions", userId);
    public Task SetAccountEnabledAsync(string userId, bool enabled, CancellationToken ct) => Log($"accountEnabled={enabled}", userId);
    public Task ConfirmCompromisedAsync(string userId, CancellationToken ct) => Log("confirmCompromised", userId);
    public Task<bool> IsConfirmedCompromisedAsync(string userId, CancellationToken ct) => Task.FromResult(false);
    public Task DismissRiskAsync(string userId, CancellationToken ct) => Log("dismissRisk", userId);
    public Task SetForceChangePasswordAsync(string userId, bool force, CancellationToken ct) => Log($"forceChangePasswordNextSignIn={force}", userId);

    public Task<UserProfile?> GetProfileAsync(string idOrUpn, CancellationToken ct) =>
        Task.FromResult<UserProfile?>(new UserProfile(idOrUpn, idOrUpn.Contains('@', StringComparison.Ordinal) ? idOrUpn : $"{idOrUpn}@offline.local",
            "Offline User", "Finance", "Accounts Payable", true));

    public Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct) => Task.FromResult<string?>("medium");

    public Task<IReadOnlyList<RiskDetection>> ListRiskDetectionsAsync(string userId, DateTimeOffset since, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<RiskDetection>>([new("anonymizedIPAddress", "medium", "atRisk", since.AddDays(29), "Lagos, NG", "203.0.113.50")]);

    // One suspicious and one ordinary rule for every user.
    public Task<IReadOnlyList<InboxRule>> ListInboxRulesAsync(string userId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<InboxRule>>(
        [
            new("AQAAAJ5dZp8=", "..", true, ["collector@evil.example"], [], [], false, false, true, null, ["invoice", "payment"], [], [], [], []),
            new("AQAAAJ5dZqA=", "Newsletters", true, [], [], [], false, false, false, "folder-1", [], [], [], ["news@contoso.com"], []),
        ]);

    public Task<string?> GetFolderNameAsync(string userId, string folderId, CancellationToken ct) => Task.FromResult<string?>("Newsletters");
    public Task DeleteInboxRuleAsync(string userId, string ruleId, CancellationToken ct) => Log($"deleteInboxRule {ruleId}", userId);

    public Task<ServicePrincipalInfo?> GetServicePrincipalByAppIdAsync(string appId, CancellationToken ct) =>
        Task.FromResult<ServicePrincipalInfo?>(new ServicePrincipalInfo("5p5p5p5p-1111-2222-3333-444444444444", appId, "Offline Mail Helper", "Unverified Ltd", false));

    public Task<IReadOnlyList<OAuthGrant>> ListGrantsForClientAsync(string clientServicePrincipalId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<OAuthGrant>>(
            [.. ConsentingUsers.Select((u, i) => new OAuthGrant($"offlineGrant{i}AbCdEfGhIj", clientServicePrincipalId, "Principal", u,
                "graph-sp-0000-0000-0000-000000000000", "User.Read Mail.ReadWrite offline_access"))]);

    public Task DeleteGrantAsync(string grantId, CancellationToken ct) => Log("deleteOAuthGrant", grantId);
    public Task<string> CreateGrantAsync(OAuthGrant grant, CancellationToken ct) => Task.FromResult("offline-recreated");

    /// <summary>Offline, GetUserAsync echoes the ID, so the grants belong to whichever users the incident names.</summary>
    private static readonly string[] ConsentingUsers = ["aaaaaaaa-1111-2222-3333-444444444444", "dddddddd-1111-2222-3333-444444444444"];

    public Task<IReadOnlyList<System.Text.Json.Nodes.JsonObject>> QueryAsync(string query, TimeSpan timespan, CancellationToken ct)
    {
        logger.LogWarning("OFFLINE KQL ({Chars} chars): {FirstLine}", query.Length, query.Split('\n').Skip(4).FirstOrDefault()?.Trim());
        return Task.FromResult<IReadOnlyList<System.Text.Json.Nodes.JsonObject>>([]);
    }

    public Task PostCardAsync(System.Text.Json.Nodes.JsonObject card, bool priority, CardEmail? email, CancellationToken ct)
    {
        var heading = card["body"] is System.Text.Json.Nodes.JsonArray body && body.Count > 0 ? body[0]?["text"] : null;
        return Log($"post card{(priority ? " (priority)" : "")}{(email is null ? "" : $" and email {email.To.Count}")}: {card.ToJsonString().Length} chars, "
            + $"heading \"{heading}\"", "teams");
    }

    public async Task<string?> CloseAsync(string incidentArmId, Soar.Core.Model.IncidentClassification classification, string comment, AssessedIncident assessed, CancellationToken ct)
    {
        await Log($"close as {classification}: {comment}", incidentArmId).ConfigureAwait(false);
        return null;
    }

    public Task<DefenderMachine?> GetMachineAsync(string machineId, CancellationToken ct) =>
        Task.FromResult<DefenderMachine?>(new DefenderMachine(machineId, "offline-device", [], null, "Active", "Medium", "10.0.0.10", "Windows11", "Medium"));

    public Task<bool> HasPendingMachineActionAsync(string machineId, string actionType, CancellationToken ct) => Task.FromResult(false);
    public Task<MachineActionResult?> FindMachineActionAsync(string machineId, string actionType, string mark, DateTimeOffset since, CancellationToken ct) =>
        Task.FromResult<MachineActionResult?>(null);
    public Task<MachineActionResult?> GetMachineActionAsync(string actionId, CancellationToken ct) =>
        Task.FromResult<MachineActionResult?>(new(actionId, MachineActionStatuses.Succeeded));

    public Task<MachineActionResult> IsolateAsync(string machineId, IsolationType type, string comment, CancellationToken ct) => Machine("isolate", machineId);
    public async Task<MachineActionResult> CancelMachineActionAsync(string actionId, string comment, CancellationToken ct)
    {
        await Log("cancel", actionId).ConfigureAwait(false);
        return new(actionId, MachineActionStatuses.Cancelled);
    }

    public Task<MachineActionResult> UnisolateAsync(string machineId, string comment, CancellationToken ct) => Machine("unisolate", machineId);
    public Task<MachineActionResult> RunAntiVirusScanAsync(string machineId, string comment, CancellationToken ct) => Machine("runAntiVirusScan", machineId);
    public Task<MachineActionResult> CollectInvestigationPackageAsync(string machineId, string comment, CancellationToken ct) => Machine("collectInvestigationPackage", machineId);

    public Task<MachineActionResult> RestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) => Machine("restrictCodeExecution", machineId);
    public Task<MachineActionResult> UnrestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) => Machine("unrestrictCodeExecution", machineId);
    public Task<MachineActionResult> StopAndQuarantineFileAsync(string machineId, string sha1, string comment, CancellationToken ct) => Machine($"stopAndQuarantineFile {sha1}", machineId);

    public Task<ExistingIndicator?> FindIndicatorAsync(Soar.Core.Model.IndicatorType type, string value, CancellationToken ct) =>
        Task.FromResult<ExistingIndicator?>(null);

    public async Task<string> SubmitIndicatorAsync(IndicatorSubmission indicator, CancellationToken ct)
    {
        await Log("submitIndicator", indicator.Value).ConfigureAwait(false);
        return $"offline-{Interlocked.Increment(ref _next)}";
    }

    public async Task<bool> DeleteIndicatorAsync(string indicatorId, CancellationToken ct)
    {
        await Log("deleteIndicator", indicatorId).ConfigureAwait(false);
        return true;
    }

    public async Task<string?> RemediateAsync(string networkMessageId, IReadOnlyList<string> recipients, EmailRemediationAction action, string displayName, string description, CancellationToken ct)
    {
        await Log($"email {action} for {recipients.Count} recipient(s)", networkMessageId).ConfigureAwait(false);
        return null;
    }

    public Task<IncidentState> GetStateAsync(string incidentArmId, CancellationToken ct) => Task.FromResult(new IncidentState("Active", null, null, []));

    public Task AddCommentAsync(string incidentArmId, string message, CancellationToken ct) => Log($"comment ({message.Length} chars): {message}", incidentArmId);
    public Task AddLabelsAsync(string incidentArmId, IReadOnlyCollection<string> labels, CancellationToken ct) => Log($"labels {string.Join(',', labels)}", incidentArmId);

    public Task AddTaskAsync(string incidentArmId, Guid taskId, string title, string description, CancellationToken ct) => Log($"task \"{title}\": {description}", incidentArmId);
    public Task SetSeverityAsync(string incidentArmId, Soar.Core.Model.IncidentSeverity severity, CancellationToken ct) => Log($"severity {severity}", incidentArmId);

    public async Task<bool> AssignIfUnownedAsync(string incidentArmId, DirectoryUser owner, CancellationToken ct)
    {
        await Log($"assign to {owner.UserPrincipalName}", incidentArmId).ConfigureAwait(false);
        return true;
    }

    public Task<IReadOnlySet<string>> FindMatchesAsync(IReadOnlyCollection<string> values, CancellationToken ct) =>
        Task.FromResult<IReadOnlySet<string>>(new HashSet<string>(values.Where(v => v.Contains("evil", StringComparison.OrdinalIgnoreCase) || v.StartsWith("198.51.100.", StringComparison.Ordinal))));

    public Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct) =>
        Log($"approval card ({card.ToJsonString().Length} chars): {request.Steps.Count} step(s), timeout {request.Timeout}, POST /api/approvals/{request.InstanceId}", request.IncidentArmId);

    private async Task<MachineActionResult> Machine(string verb, string machineId)
    {
        await Log(verb, machineId).ConfigureAwait(false);
        return new MachineActionResult($"offline-{Interlocked.Increment(ref _next)}", "Pending");
    }

    private Task Log(string what, string target)
    {
        logger.LogWarning("OFFLINE {What} -> {Target}", what, target);
        return Task.CompletedTask;
    }

    public static void Register(IServiceCollection services)
    {
        services.AddSingleton<OfflineClients>();
        services.Replace(ServiceDescriptor.Singleton<IUserDirectory>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IIdentityResponseClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IDefenderClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IEmailRemediationClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IIncidentWriter>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IThreatIntelLookup>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IApprovalRequester>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IUserProfileClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IMailboxRuleClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IOAuthGrantClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<IHuntingClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<ISentinelLogsClient>(sp => sp.GetRequiredService<OfflineClients>()));
        services.Replace(ServiceDescriptor.Singleton<INotificationClient>(sp => sp.GetRequiredService<OfflineClients>()));
    }
}
