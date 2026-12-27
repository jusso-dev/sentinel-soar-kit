using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// Runs that are about some of an incident's alerts (DESIGN.md 5.7), on an incident Defender put together from three:
/// a stolen token (alice), malware (ws-0042, a file) and a phishing email (to bob, with a link).
/// </summary>
public class PartialRunTests
{
    private const string Token = "d0d0d0d0-1161-4000-8000-000000001161";
    private const string Malware = "d0d0d0d0-1162-4000-8000-000000001162";
    private const string Phish = "d0d0d0d0-1163-4000-8000-000000001163";

    private readonly Kit _kit = new();

    // As SecurityAlert stores them: nested, cross-referenced, and with the ID in a different field per product.
    private readonly Dictionary<string, string> _entities = new()
    {
        [Token] = $$"""[{"$id":"2","Name":"alice","UPNSuffix":"contoso.com","AadUserId":"{{Kit.AliceId.ToUpperInvariant()}}","Type":"account"},{"$id":"3","Address":"203.0.113.50","Type":"ip"}]""",
        [Malware] = $$"""[{"$id":"1","HostName":"ws-0042","DnsDomain":"corp.contoso.com","MdatpDeviceId":"{{Kit.Workstation}}","Type":"host"},{"$id":"2","Name":"x.exe","Type":"file","Host":{"$ref":"1"},"FileHashes":[{"Algorithm":"SHA1","Value":"87662BC3D60E4200CEAF7AAE249D1C343F4B83C9","Type":"filehash"}]}]""",
        [Phish] = """[{"$id":"1","NetworkMessageId":"73ca4154-58d8-43d0-a890-08dc18c52e6d","Recipient":"bob@contoso.com","Type":"mail-message"},{"$id":"2","Name":"bob","UPNSuffix":"contoso.com","Type":"account"},{"$id":"3","Url":"https://evil-invoices.example/pay/","Type":"url"}]""",
    };

    public PartialRunTests() => _kit.SentinelLogs.Respond = q => !IsEntityQuery(q) ? []
        : [.. _entities.Where(e => Ids(q).Contains(e.Key)).Select(e => new JsonObject { ["SystemAlertId"] = e.Key, ["Entities"] = e.Value })];

    /// <summary>Values travel base64-encoded, so none can break out of its literal (Kql.Let).</summary>
    private static string[] Ids(string q) => System.Text.Json.JsonSerializer.Deserialize<string[]>(Convert.FromBase64String(q.Split('"')[1]))!;

    private static bool IsEntityQuery(string q) => q.Contains("project SystemAlertId, Entities", StringComparison.Ordinal);

    private static WorkflowInput Input(string playbook, string[]? alerts, bool followUp = false, string instance = "inst", string fixture = "merged") =>
        new(Fixtures.Incident(fixture), playbook, $"corr-{instance}") { AlertIds = alerts, FollowUp = followUp, InstanceId = instance };

    private Task<PlanResult> Plan(string playbook, string[]? alerts, bool followUp = false, string instance = "inst") =>
        _kit.Workflow.PlanAsync(Input(playbook, alerts, followUp, instance), default);

    private static string Targets(PlanResult r, ActionMode mode) =>
        string.Join(" ", r.Plan.Steps.Where(s => s.Mode == mode).Select(s => $"{s.ActionName}:{(s.TargetId == Kit.AliceId ? "alice" : s.TargetId)}"));

    [Fact]
    public async Task Acts_only_on_the_people_in_the_matching_alert()
    {
        var plan = await Plan(PlaybookTypes.RespondUser, [Token]);

        // The incident is High and this alert is Medium, so confirming alice as compromised asks first.
        Assert.Equal("revoke-sessions:alice", Targets(plan, ActionMode.Auto));
        Assert.Equal("confirm-compromised:alice disable-user:alice", Targets(plan, ActionMode.RequiresApproval));
        Assert.Contains(plan.Plan.Notes, n => n.Contains("\"Anomalous Token\"", StringComparison.Ordinal) && n.Contains("2 other alert(s)", StringComparison.Ordinal));
        Assert.Contains(plan.Plan.Notes, n => n.StartsWith("Left alone", StringComparison.Ordinal) && n.Contains(Kit.BobUpn, StringComparison.Ordinal));
        Assert.Equal(Kit.AliceId, Assert.Single(plan.EnrichedIncident!.Accounts).ObjectId);
    }

    [Fact]
    public async Task Finds_devices_files_and_links_however_the_alert_writes_them()
    {
        var device = (await Plan(PlaybookTypes.RespondDevice, [Malware])).EnrichedIncident!;
        Assert.Equal((Kit.Workstation, IndicatorType.FileSha1), (Assert.Single(device.Hosts).MachineId, Assert.Single(device.Indicators).Type));
        Assert.Empty(device.Accounts);

        var email = (await Plan(PlaybookTypes.RespondEmail, [Phish])).EnrichedIncident!;
        Assert.Equal(("https://evil-invoices.example/pay", Kit.BobUpn), (Assert.Single(email.Indicators).Value, Assert.Single(email.Accounts).Upn));
        Assert.Single(email.MailMessages);
        Assert.Empty(email.Hosts);
    }

    [Fact]
    public async Task Every_alert_means_the_whole_incident_and_no_lookup()
    {
        var plan = await Plan(PlaybookTypes.RespondIoc, [Token, Malware, Phish]);
        Assert.Null(plan.EnrichedIncident!.Focus);
        Assert.DoesNotContain(_kit.SentinelLogs.Queries, q => IsEntityQuery(q.Query));
    }

    [Fact]
    public async Task Alerts_the_payload_left_out_still_count_as_others()
    {
        var input = Input(PlaybookTypes.RespondUser, ["d0d0d0d0-0101-4000-8000-000000000101"], fixture: "identity-high");
        _entities["d0d0d0d0-0101-4000-8000-000000000101"] = _entities[Token];
        input = input with { Incident = input.Incident with { AlertCount = 4 } };
        Assert.Equal(3, (await _kit.Workflow.PlanAsync(input, default)).EnrichedIncident!.Focus!.OtherAlerts);
    }

    public static TheoryData<string> Unreadable => ["missing", "broken", "error"];

    /// <summary>Not knowing whose alert it is must never mean acting on everyone, or on no one.</summary>
    [Theory]
    [MemberData(nameof(Unreadable))]
    public async Task When_the_alert_cant_be_read_every_action_asks_first(string how)
    {
        switch (how)
        {
            case "missing": _entities.Remove(Token); break;
            case "broken": _entities[Token] = "[{\"Type\":"; break;
            default: _kit.SentinelLogs.Throw = new HttpRequestException("down"); break;
        }

        var plan = await Plan(PlaybookTypes.RespondUser, [Token]);

        Assert.Equal("", Targets(plan, ActionMode.Auto));
        Assert.Contains("revoke-sessions:alice", Targets(plan, ActionMode.RequiresApproval), StringComparison.Ordinal);
        Assert.Contains($"revoke-sessions:{Kit.BobUpn}", Targets(plan, ActionMode.RequiresApproval), StringComparison.Ordinal);
        Assert.Contains(plan.Plan.Notes, n => n.Contains("couldn't be checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Entities_already_parsed_to_json_are_read_too()
    {
        _kit.SentinelLogs.Respond = q => IsEntityQuery(q) ? [new JsonObject { ["SystemAlertId"] = Token, ["Entities"] = JsonNode.Parse(_entities[Token]) }] : [];
        Assert.Equal(Kit.AliceId, Assert.Single((await Plan(PlaybookTypes.RespondUser, [Token])).EnrichedIncident!.Accounts).ObjectId);
    }

    [Fact]
    public async Task An_alert_with_no_entities_leaves_nobody_to_act_on()
    {
        _entities[Token] = "";
        Assert.Empty((await Plan(PlaybookTypes.RespondUser, [Token])).Plan.Steps);
    }

    [Fact]
    public async Task Oversized_alert_entities_fail_closed_and_ask_for_approval()
    {
        var values = string.Join(",", Enumerable.Range(0, 10_005).Select(i => $"\"v{i}\""));
        _entities[Token] = $"[{values}]";

        var plan = await Plan(PlaybookTypes.RespondUser, [Token]);
        Assert.False(plan.EnrichedIncident!.Focus!.EntitiesKnown);
        Assert.Equal("", Targets(plan, ActionMode.Auto));
        Assert.Contains("revoke-sessions:alice", Targets(plan, ActionMode.RequiresApproval), StringComparison.Ordinal);
        Assert.Contains(plan.Plan.Notes, n => n.Contains("couldn't be checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Never_closes_an_incident_it_only_saw_part_of()
    {
        _kit.Use("""
            { "id": "tidy", "name": "Tidy", "description": "d", "owner": "o", "trigger": { "alertNameContains": ["token"] },
              "steps": [ { "do": "close-incident", "with": { "classification": "BenignPositive", "comment": "c" } }, { "do": "tag-incident", "with": { "tags": ["seen"] } } ] }
            """);
        // Alone on an incident it would close, so it's the other alerts that stop it.
        var whole = await _kit.Workflow.PlanAsync(Input("tidy", null, fixture: "identity-high") with { InstanceId = "x" }, default);
        Assert.Contains(whole.Plan.Steps, s => s.ActionName == ActionNames.CloseIncident);

        var part = await Plan("tidy", [Token]);
        Assert.Equal([ActionNames.TagIncident], part.Plan.Steps.Select(s => s.ActionName));
        Assert.Contains(part.Plan.Notes, n => n.StartsWith("Not closing", StringComparison.Ordinal));
    }

    [Fact]
    public void A_clean_verdict_on_one_alert_isnt_put_on_the_incident()
    {
        var plan = new ResponsePlan("p", [], []) { Labels = [IncidentLabels.Clean, "other"] };
        var incident = Fixtures.Incident("merged");
        Assert.Equal(["other"], PlanRules.ForFocus(plan, new AlertFocus(["a"], 1, true, []), false, incident, _kit.Config.FanOut).Labels);
        Assert.Same(plan, PlanRules.ForFocus(plan, null, false, incident, _kit.Config.FanOut));
    }

    /// <summary>Six alerts, one user each, arriving one at a time: no single run would see more than one user.</summary>
    [Fact]
    public async Task The_cap_on_users_counts_the_whole_incident()
    {
        var input = Input(PlaybookTypes.RespondUser, [Token], followUp: true);
        var crowd = input.Incident.Accounts.Concat(Enumerable.Range(0, 4).Select(i => new AccountEntity($"user{i}@contoso.com", null))).ToList();

        var over = await _kit.Workflow.PlanAsync(input with { Incident = input.Incident with { Accounts = crowd } }, default);
        Assert.Equal("", Targets(over, ActionMode.Auto));
        Assert.Contains(over.Plan.Notes, n => n.Contains("6 users in all", StringComparison.Ordinal));

        var at = await _kit.Workflow.PlanAsync(input with { Incident = input.Incident with { Accounts = crowd[..5] } }, default);
        Assert.NotEqual("", Targets(at, ActionMode.Auto));
    }

    private sealed class Ops(Kit kit, ApprovalDecision? decision) : IWorkflowOperations
    {
        public List<ApprovalRequest> Asked { get; } = [];
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            Asked.Add(request);
            return kit.Workflow.RequestApprovalAsync(request, default);
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => Task.FromResult(decision);
        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);
        public Task AuditNotRunAsync(WriteBackInput input) => kit.Workflow.AuditNotRunAsync(input, default);
        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => kit.Workflow.ConfirmAsync(input, default);
        public Task WriteConfirmationAsync(WriteBackInput input) => kit.Workflow.WriteConfirmationAsync(input, default);
        public Task DelayAsync(TimeSpan delay)
        {
            kit.Time.Advance(delay);
            return Task.CompletedTask;
        }

        public DateTimeOffset UtcNow => kit.Time.GetUtcNow();
    }

    private async Task<Ops> Run(WorkflowInput input, ApprovalDecision? decision)
    {
        var ops = new Ops(_kit, decision);
        await IncidentWorkflow.RunAsync(input, input.InstanceId!, ops);
        return ops;
    }

    private static readonly ApprovalDecision Yes = new(true, Kit.ApproverUpn);
    private static readonly ApprovalDecision No = new(false, Kit.ApproverUpn);

    [Fact]
    public async Task Another_alert_about_someone_already_dealt_with_does_nothing_more()
    {
        await Run(Input(PlaybookTypes.RespondUser, [Token], instance: "first"), Yes);
        var (calls, comments) = (_kit.Identity.Calls.Count, _kit.Incidents.Comments.Count);

        // The second alert is about alice too.
        _entities[Malware] = _entities[Token];
        var again = await Run(Input(PlaybookTypes.RespondUser, [Malware], followUp: true, instance: "second"), Yes);

        Assert.Empty(again.Asked);
        Assert.Equal((calls, comments), (_kit.Identity.Calls.Count, _kit.Incidents.Comments.Count));
    }

    [Fact]
    public async Task Approvers_arent_asked_again_while_the_first_card_would_still_be_open()
    {
        var first = await Run(Input(PlaybookTypes.RespondUser, [Token], instance: "first"), No);
        Assert.Equal([ActionNames.ConfirmCompromised, ActionNames.DisableUser], Assert.Single(first.Asked).Steps.Select(s => s.ActionName));

        _entities[Malware] = _entities[Token];
        var soon = await Plan(PlaybookTypes.RespondUser, [Malware], followUp: true, instance: "second");
        Assert.Empty(soon.Plan.Steps);
        Assert.Contains(soon.Plan.Notes, n => n.Contains("already asked", StringComparison.Ordinal));

        // Its own card doesn't count: a run that failed after asking has to be able to ask again.
        Assert.Contains(ActionNames.DisableUser, (await Plan(PlaybookTypes.RespondUser, [Token], instance: "first")).Plan.Steps.Select(s => s.ActionName));

        // Later, a new alert is new evidence. That goes for what was done, too: she has signed in again since.
        _kit.Time.Advance(TimeSpan.FromHours(25));
        Assert.Equal([ActionNames.RevokeSessions, ActionNames.ConfirmCompromised, ActionNames.DisableUser], (await Plan(PlaybookTypes.RespondUser, [Malware], followUp: true, instance: "second")).Plan.Steps.Select(s => s.ActionName));
    }

    [Fact]
    public async Task A_new_alert_about_someone_else_still_acts()
    {
        await Run(Input(PlaybookTypes.RespondUser, [Token], instance: "first"), Yes);
        var next = await Run(Input(PlaybookTypes.RespondUser, [Phish], followUp: true, instance: "second"), Yes);
        Assert.All(Assert.Single(next.Asked).Steps, s => Assert.Equal(Kit.BobUpn, s.TargetId));
        Assert.Contains($"enabled=False:{Kit.BobUpn}", _kit.Identity.Calls);
        Assert.Contains("added after this playbook first ran", _kit.Incidents.Comments[^1].Message, StringComparison.Ordinal);
    }

    private sealed class Broken : IAlertLedger
    {
        public Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task<IReadOnlyList<HandledAlert>> ClaimAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task<Lease?> TryAskAsync(string stepKey, Lease asking, DateTimeOffset now, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task SetAskedAsync(string stepKey, Lease asked, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task ClearAskedAsync(string stepKey, string owner, CancellationToken ct) => throw new InvalidOperationException("table down");
    }

    [Fact]
    public async Task Losing_the_record_of_a_card_means_asking_again_not_failing()
    {
        var kit = new Kit(ledger: new Broken());
        var plan = await kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, null, fixture: "identity-high"), default);
        Assert.Contains(ActionNames.DisableUser, plan.Plan.Steps.Select(s => s.ActionName));
        await kit.Workflow.RequestApprovalAsync(new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.High, plan.Plan.Steps, [], TimeSpan.FromHours(1), "c") { Incident = plan.EnrichedIncident }, default);
        Assert.Single(kit.ApprovalRequester.Requests);
    }

    /// <summary>
    /// The kit disabled alice on an incident Defender then merged into this one. People can only open this one, so undo
    /// has to find it from here. But only what was done for the alerts that moved.
    /// </summary>
    [Fact]
    public async Task Undo_reaches_what_was_done_before_a_merge()
    {
        var source = Kit.IncidentArmId[..^1] + "9";
        ActionRecord Done(string target, string correlation) => new(source, ActionNames.DisableUser, target, null, correlation, null, $"key-{target}", _kit.Time.GetUtcNow());
        await _kit.History.AddAsync(Done(Kit.AliceId, "ran-for-token"), default);
        await _kit.History.AddAsync(Done(Kit.BobId, "ran-for-something-else"), default);
        await _kit.Ledger.AddAsync([new HandledAlert(Token, PlaybookTypes.RespondUser, source, "i", "ran-for-token")], default);

        var undo = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUndo, null), default);
        Assert.Equal(Kit.AliceId, Assert.Single(undo.Plan.Steps).TargetId);
    }

    [Fact]
    public void New_fields_survive_durable_serialisation()
    {
        var input = Input(PlaybookTypes.RespondUser, [Token], followUp: true);
        input = input with { Unsure = true, Incident = input.Incident with { Focus = new AlertFocus(["a"], 2, true, ["bob"]) { Severity = IncidentSeverity.Low } } };
        var back = System.Text.Json.JsonSerializer.Deserialize<WorkflowInput>(System.Text.Json.JsonSerializer.Serialize(input))!;
        Assert.Equal((Token, true, "inst"), (Assert.Single(back.AlertIds!), back.FollowUp, back.InstanceId));
        Assert.Equal((3, 3, 2, true), (back.Incident.Alerts.Count, back.Incident.AlertCount, back.Incident.Focus!.OtherAlerts, back.Incident.Focus.EntitiesKnown));
        Assert.Equal(["CredentialAccess"], back.Incident.Alerts[0].Tactics);
        Assert.Equal((true, IncidentSeverity.Low, IncidentSeverity.Medium), (back.Unsure, back.Incident.Focus.Severity, back.Incident.Alerts[0].Severity));

        // An orchestration started by the previous release has none of them.
        var old = System.Text.Json.JsonSerializer.Deserialize<WorkflowInput>($$"""{"Incident":{"IncidentArmId":"{{Kit.IncidentArmId}}"},"Playbook":"respond-user","CorrelationId":"c"}""")!;
        Assert.Null(old.AlertIds);
        Assert.Empty(old.Incident.Alerts);
    }
}
