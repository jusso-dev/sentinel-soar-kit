using System.Collections.Concurrent;
using Soar.Core.Abstractions;
using Soar.Core.Model;

namespace Soar.Testing;

/// <summary>In-memory Entra directory. Records every lookup.</summary>
public sealed class FakeUserDirectory : IUserDirectory
{
    public Dictionary<string, DirectoryUser> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, HashSet<string>> GroupMembers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<string>> Roles { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Exception? ThrowOnLookup { get; set; }
    public int Lookups { get; private set; }

    public FakeUserDirectory AddUser(string id, string upn, bool enabled = true)
    {
        var user = new DirectoryUser(id, upn, enabled, upn);
        Users[id] = user;
        Users[upn] = user;
        return this;
    }

    public FakeUserDirectory AddToGroup(string groupId, string userId)
    {
        if (!GroupMembers.TryGetValue(groupId, out var members))
        {
            GroupMembers[groupId] = members = new(StringComparer.OrdinalIgnoreCase);
        }

        members.Add(userId);
        return this;
    }

    public FakeUserDirectory AddRole(string userId, string roleTemplateId)
    {
        if (!Roles.TryGetValue(userId, out var roles))
        {
            Roles[userId] = roles = [];
        }

        roles.Add(roleTemplateId);
        return this;
    }

    public Task<DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct)
    {
        Lookups++;
        if (ThrowOnLookup is not null)
        {
            throw ThrowOnLookup;
        }

        return Task.FromResult(Users.GetValueOrDefault(idOrUpn));
    }

    public Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct) =>
        Task.FromResult(GroupMembers.TryGetValue(groupId, out var m) && m.Contains(userId));

    public Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyCollection<string>>(Roles.TryGetValue(userId, out var r) ? r : []);
}

/// <summary>Records identity write calls.</summary>
public sealed class FakeIdentityClient : IIdentityResponseClient
{
    public ConcurrentQueue<string> Calls { get; } = new();
    public Exception? ThrowOnCall { get; set; }

    public Task RevokeSignInSessionsAsync(string userId, CancellationToken ct) => Record($"revoke:{userId}");
    public Task SetAccountEnabledAsync(string userId, bool enabled, CancellationToken ct) => Record($"enabled={enabled}:{userId}");
    /// <summary>Who ID Protection has as confirmed compromised, whoever said so.</summary>
    public HashSet<string> Confirmed { get; } = new(StringComparer.OrdinalIgnoreCase);

    public async Task ConfirmCompromisedAsync(string userId, CancellationToken ct)
    {
        await Record($"confirm:{userId}");
        Confirmed.Add(userId);
    }

    public Task<bool> IsConfirmedCompromisedAsync(string userId, CancellationToken ct) => Task.FromResult(Confirmed.Contains(userId));

    public async Task DismissRiskAsync(string userId, CancellationToken ct)
    {
        await Record($"dismiss:{userId}");
        Confirmed.Remove(userId);
    }

    public Task SetForceChangePasswordAsync(string userId, bool force, CancellationToken ct) => Record($"force-password={force}:{userId}");

    private Task Record(string call)
    {
        if (ThrowOnCall is not null)
        {
            throw ThrowOnCall;
        }

        Calls.Enqueue(call);
        return Task.CompletedTask;
    }
}

/// <summary>In-memory Defender for Endpoint. Records every write.</summary>
public sealed class FakeDefenderClient : IDefenderClient
{
    public Dictionary<string, DefenderMachine> Machines { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<(string MachineId, string Type)> Pending { get; } = [];
    public ConcurrentQueue<string> Calls { get; } = new();
    public List<IndicatorSubmission> Indicators { get; } = [];
    public Exception? ThrowOnMachineLookup { get; set; }
    private int _next;

    public FakeDefenderClient AddMachine(string id, string? name = null, string? group = null, params string[] tags)
    {
        Machines[id] = new DefenderMachine(id, name, tags, group, "Active", "Medium", "10.1.1.1", "Windows11", "Low");
        return this;
    }

    public Task<DefenderMachine?> GetMachineAsync(string machineId, CancellationToken ct)
    {
        if (ThrowOnMachineLookup is not null)
        {
            throw ThrowOnMachineLookup;
        }

        return Task.FromResult(Machines.GetValueOrDefault(machineId));
    }

    public Task<bool> HasPendingMachineActionAsync(string machineId, string actionType, CancellationToken ct) =>
        Task.FromResult(Pending.Contains((machineId, actionType)));

    /// <summary>What a search for recent actions finds, by type.</summary>
    public Func<string, string?> RecentAction { get; set; } = _ => null;

    public Task<MachineActionResult?> FindMachineActionAsync(string machineId, string actionType, string mark, DateTimeOffset since, CancellationToken ct) =>
        Task.FromResult(mark.Length == 0 && RecentAction(actionType) is { } status ? new MachineActionResult("ma-other", status) : null);

    /// <summary>Defender's answer when it won't isolate.</summary>
    public Exception? ThrowOnIsolate { get; set; }

    /// <summary>What Defender says about an action it accepted, given how many times it's been asked. Null: it doesn't know it.</summary>
    public Func<int, string?> StatusOnLook { get; set; } = _ => "Succeeded";
    public int Looks { get; private set; }

    public Task<MachineActionResult?> GetMachineActionAsync(string actionId, CancellationToken ct) =>
        Task.FromResult(StatusOnLook(++Looks) is { } status ? new MachineActionResult(actionId, status) : null);

    public Task<MachineActionResult> IsolateAsync(string machineId, IsolationType type, string comment, CancellationToken ct) =>
        ThrowOnIsolate is null ? Action($"isolate:{type}:{machineId}") : throw ThrowOnIsolate;

    public Task<MachineActionResult> CancelMachineActionAsync(string actionId, string comment, CancellationToken ct)
    {
        Calls.Enqueue($"cancel:{actionId}");
        return Task.FromResult(new MachineActionResult(actionId, StatusOnLook(++Looks) ?? "Unknown"));
    }

    /// <summary>Defender's answer when it won't take a release or the lifting of a restriction.</summary>
    public Exception? ThrowOnRelease { get; set; }

    public Task<MachineActionResult> UnisolateAsync(string machineId, string comment, CancellationToken ct) =>
        ThrowOnRelease is null ? Action($"unisolate:{machineId}") : throw ThrowOnRelease;

    public Task<MachineActionResult> RunAntiVirusScanAsync(string machineId, string comment, CancellationToken ct) =>
        Action($"scan:{machineId}");

    public Task<MachineActionResult> CollectInvestigationPackageAsync(string machineId, string comment, CancellationToken ct) =>
        Action($"collect:{machineId}");

    public Task<MachineActionResult> RestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) =>
        Action($"restrict:{machineId}");

    public Task<MachineActionResult> UnrestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) =>
        ThrowOnRelease is null ? Action($"unrestrict:{machineId}") : throw ThrowOnRelease;

    public Task<MachineActionResult> StopAndQuarantineFileAsync(string machineId, string sha1, string comment, CancellationToken ct) =>
        Action($"quarantine:{sha1}:{machineId}");

    /// <summary>Entries the client made, by value.</summary>
    public Dictionary<string, ExistingIndicator> Existing { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<ExistingIndicator?> FindIndicatorAsync(IndicatorType type, string value, CancellationToken ct) => Task.FromResult(Existing.GetValueOrDefault(value));

    public Task<string> SubmitIndicatorAsync(IndicatorSubmission indicator, CancellationToken ct)
    {
        Indicators.Add(indicator);
        Calls.Enqueue($"indicator:{indicator.Type}:{indicator.Value}");
        return Task.FromResult($"ind-{Interlocked.Increment(ref _next)}");
    }

    public Task<bool> DeleteIndicatorAsync(string indicatorId, CancellationToken ct)
    {
        Calls.Enqueue($"delete-indicator:{indicatorId}");
        return Task.FromResult(true);
    }

    private Task<MachineActionResult> Action(string call)
    {
        Calls.Enqueue(call);
        return Task.FromResult(new MachineActionResult($"ma-{Interlocked.Increment(ref _next)}", "Pending"));
    }
}

public sealed class FakeEmailClient : IEmailRemediationClient
{
    public ConcurrentQueue<(string MessageId, IReadOnlyList<string> Recipients, EmailRemediationAction Action)> Calls { get; } = new();

    public Task<string?> RemediateAsync(string networkMessageId, IReadOnlyList<string> recipients, EmailRemediationAction action, string displayName, string description, CancellationToken ct)
    {
        Calls.Enqueue((networkMessageId, recipients, action));
        return Task.FromResult<string?>("https://security.microsoft.com/action-center/history?bulkId=1");
    }
}

public sealed class FakeIncidentWriter : IIncidentWriter
{
    public List<(string Incident, string Message)> Comments { get; } = [];
    public List<(string Incident, IReadOnlyCollection<string> Labels)> Labels { get; } = [];
    public List<(string Incident, Soar.Core.Model.IncidentClassification Classification, string Comment)> Closed { get; } = [];
    public Exception? ThrowOnLabels { get; set; }
    public List<(string Incident, Guid Id, string Title, string Description)> Tasks { get; } = [];
    public List<(string Incident, Soar.Core.Model.IncidentSeverity Severity)> Severities { get; } = [];
    public DirectoryUser? Owner { get; set; }

    public Task AddTaskAsync(string incidentArmId, Guid taskId, string title, string description, CancellationToken ct)
    {
        Tasks.Add((incidentArmId, taskId, title, description));
        return Task.CompletedTask;
    }

    public Task<bool> AssignIfUnownedAsync(string incidentArmId, DirectoryUser owner, CancellationToken ct)
    {
        if (Owner is not null)
        {
            return Task.FromResult(false);
        }

        Owner = owner;
        return Task.FromResult(true);
    }

    public Task SetSeverityAsync(string incidentArmId, Soar.Core.Model.IncidentSeverity severity, CancellationToken ct)
    {
        Severities.Add((incidentArmId, severity));
        return Task.CompletedTask;
    }

    /// <summary>What became of the incident by the time an approval is acted on. Null: Sentinel doesn't answer.</summary>
    public IncidentState? State { get; set; } = new("Active", null, null, []);

    public Task<IncidentState> GetStateAsync(string incidentArmId, CancellationToken ct) =>
        State is { } state ? Task.FromResult(state) : throw new HttpRequestException("Sentinel is down.");

    /// <summary>The incident as it is by the time something tries to close it. Null: it hasn't changed.</summary>
    public AssessedIncident? Live { get; set; }

    public Task<string?> CloseAsync(string incidentArmId, Soar.Core.Model.IncidentClassification classification, string comment, AssessedIncident assessed, CancellationToken ct)
    {
        if (Live is { } live && (live.Alerts > assessed.Alerts || live.Severity > assessed.Severity))
        {
            return Task.FromResult<string?>($"it has {live.Alerts} alerts now.");
        }

        Closed.Add((incidentArmId, classification, comment));
        return Task.FromResult<string?>(null);
    }

    public Task AddCommentAsync(string incidentArmId, string message, CancellationToken ct)
    {
        Comments.Add((incidentArmId, message));
        return Task.CompletedTask;
    }

    public Task AddLabelsAsync(string incidentArmId, IReadOnlyCollection<string> labels, CancellationToken ct)
    {
        if (ThrowOnLabels is not null)
        {
            throw ThrowOnLabels;
        }

        Labels.Add((incidentArmId, labels));
        return Task.CompletedTask;
    }
}

public sealed class FakeThreatIntel : IThreatIntelLookup
{
    public HashSet<string> Known { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<IReadOnlySet<string>> FindMatchesAsync(IReadOnlyCollection<string> values, CancellationToken ct) =>
        Task.FromResult<IReadOnlySet<string>>(new HashSet<string>(values.Where(Known.Contains), StringComparer.OrdinalIgnoreCase));
}

public sealed class FakeUserProfiles : IUserProfileClient
{
    public Dictionary<string, UserProfile> Profiles { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> Risk { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Exception? ThrowOnRisk { get; set; }

    public Task<UserProfile?> GetProfileAsync(string idOrUpn, CancellationToken ct) => Task.FromResult(Profiles.GetValueOrDefault(idOrUpn));

    public Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct) =>
        ThrowOnRisk is not null ? throw ThrowOnRisk : Task.FromResult<string?>(Risk.GetValueOrDefault(userId, "none"));

    public Dictionary<string, IReadOnlyList<RiskDetection>> Detections { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Exception? ThrowOnDetections { get; set; }
    public List<(string UserId, DateTimeOffset Since)> DetectionReads { get; } = [];

    public Task<IReadOnlyList<RiskDetection>> ListRiskDetectionsAsync(string userId, DateTimeOffset since, CancellationToken ct)
    {
        DetectionReads.Add((userId, since));
        return ThrowOnDetections is not null ? throw ThrowOnDetections : Task.FromResult(Detections.GetValueOrDefault(userId, []));
    }
}

/// <summary>Records every query; returns rows from a responder function keyed on query text.</summary>
public class FakeKqlClient
{
    public List<(string Query, TimeSpan Timespan)> Queries { get; } = [];
    public Func<string, IReadOnlyList<System.Text.Json.Nodes.JsonObject>> Respond { get; set; } = _ => [];
    public Exception? Throw { get; set; }

    public Task<IReadOnlyList<System.Text.Json.Nodes.JsonObject>> QueryAsync(string query, TimeSpan timespan, CancellationToken ct)
    {
        Queries.Add((query, timespan));
        return Throw is not null ? throw Throw : Task.FromResult(Respond(query));
    }
}

public sealed class FakeHunting : FakeKqlClient, IHuntingClient;

public sealed class FakeSentinelLogs : FakeKqlClient, ISentinelLogsClient;

public sealed class FakeMailboxRules : IMailboxRuleClient
{
    public Dictionary<string, List<InboxRule>> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<(string User, string RuleId)> Deleted { get; } = [];

    /// <summary>Users whose mailbox Graph can't read.</summary>
    public HashSet<string> Unreadable { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Listed { get; } = [];

    public Task<IReadOnlyList<InboxRule>> ListInboxRulesAsync(string userId, CancellationToken ct)
    {
        Listed.Add(userId);
        return Unreadable.Contains(userId) ? throw new HttpRequestException("404") : List(userId);
    }

    private Task<IReadOnlyList<InboxRule>> List(string userId) =>
        Task.FromResult<IReadOnlyList<InboxRule>>(Rules.TryGetValue(userId, out var r) ? [.. r] : []);

    public Task<string?> GetFolderNameAsync(string userId, string folderId, CancellationToken ct) => Task.FromResult(Folders.GetValueOrDefault(folderId));

    public Task DeleteInboxRuleAsync(string userId, string ruleId, CancellationToken ct)
    {
        Deleted.Add((userId, ruleId));
        Rules.GetValueOrDefault(userId)?.RemoveAll(r => r.Id == ruleId);
        return Task.CompletedTask;
    }

    public static InboxRule Rule(string id, string name, IReadOnlyList<string>? forwardTo = null, bool delete = false, string? moveTo = null,
        IReadOnlyList<string>? subjectContains = null, bool markAsRead = false, IReadOnlyList<string>? redirectTo = null) =>
        new(id, name, true, forwardTo ?? [], redirectTo ?? [], [], delete, false, markAsRead, moveTo, subjectContains ?? [], [], [], [], []);
}

public sealed class FakeOAuthGrants : IOAuthGrantClient
{
    public Dictionary<string, ServicePrincipalInfo> ServicePrincipals { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<OAuthGrant> Grants { get; } = [];
    public List<string> Deleted { get; } = [];
    public List<OAuthGrant> Created { get; } = [];

    public Task<ServicePrincipalInfo?> GetServicePrincipalByAppIdAsync(string appId, CancellationToken ct) =>
        Task.FromResult(ServicePrincipals.GetValueOrDefault(appId));

    public Task<IReadOnlyList<OAuthGrant>> ListGrantsForClientAsync(string clientServicePrincipalId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<OAuthGrant>>([.. Grants.Where(g => g.ClientId == clientServicePrincipalId)]);

    public Task DeleteGrantAsync(string grantId, CancellationToken ct)
    {
        Deleted.Add(grantId);
        Grants.RemoveAll(g => g.Id == grantId);
        return Task.CompletedTask;
    }

    public Task<string> CreateGrantAsync(OAuthGrant grant, CancellationToken ct)
    {
        Created.Add(grant);
        return Task.FromResult("recreated-1");
    }
}

public sealed class FakeNotifications : INotificationClient
{
    public List<(System.Text.Json.Nodes.JsonObject Card, bool Priority, CardEmail? Email)> Posted { get; } = [];

    /// <summary>What the post fails with. The email that goes with a card Teams refused is in <see cref="Emailed"/>.</summary>
    public Exception? Throw { get; set; }
    public List<CardEmail> Emailed { get; } = [];

    public Task PostCardAsync(System.Text.Json.Nodes.JsonObject card, bool priority, CardEmail? email, CancellationToken ct)
    {
        if (email is not null && Throw is null or CardNotPostedException)
        {
            Emailed.Add(email!);
        }

        if (Throw is not null)
        {
            throw Throw;
        }

        Posted.Add((card, priority, email));
        return Task.CompletedTask;
    }
}

public sealed class FakeApprovalRequester : Soar.Core.Approvals.IApprovalRequester
{
    public List<(Soar.Core.Approvals.ApprovalRequest Request, System.Text.Json.Nodes.JsonObject Card)> Requests { get; } = [];

    public Task RequestAsync(Soar.Core.Approvals.ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct)
    {
        Requests.Add((request, card));
        return Task.CompletedTask;
    }
}
