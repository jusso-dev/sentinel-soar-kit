using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Indicators;
using Soar.Core.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>Ways the kit could have acted on the wrong thing, twice, unseen, or not at all, found in review.</summary>
public class SafetyRegressionTests
{
    private readonly Kit _kit = new();

    private static readonly ApprovalDecision Yes = new(true, Kit.ApproverUpn);

    private sealed class Ops(Kit kit, params ApprovalDecision?[] answers) : IWorkflowOperations
    {
        private readonly Queue<ApprovalDecision?> _answers = new(answers);
        public List<ApprovalRequest> Asked { get; } = [];
        public int FailComments { get; set; }
        public bool FailPlan { get; set; }
        public Task<PlanResult> PlanAsync(WorkflowInput input) =>
            FailPlan ? throw new InvalidOperationException("storage is down") : kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            Asked.Add(request);
            return kit.Workflow.RequestApprovalAsync(request, default);
        }

        public TimeSpan AnswerTakes { get; set; }
        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
        {
            kit.Time.Advance(AnswerTakes);
            return Task.FromResult(_answers.Count > 1 ? _answers.Dequeue() : _answers.Peek());
        }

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

    private static WorkflowInput Input(string playbook, IncidentContext incident, string run = "inst") => new(incident, playbook, $"corr-{run}") { InstanceId = run };

    private IncidentContext Crowd(int people)
    {
        // In the directory, or nobody would be asked about them.
        foreach (var i in Enumerable.Range(0, people))
        {
            _kit.Directory.AddUser($"c0c0c0c0-1111-2222-3333-{i:D12}", $"user{i}@contoso.com");
        }

        return Fixtures.Incident("identity-high") with
        {
            Accounts = [.. Enumerable.Range(0, people).Select(i => new AccountEntity($"user{i}@contoso.com", null))],
        };
    }

    /// <summary>Sentinel was told "accepted". Without a card, an incident the kit never looked at looks like one it's handling.</summary>
    [Theory]
    [InlineData(SoarMode.Enforce, 1)]
    [InlineData(SoarMode.DryRun, 1)]
    [InlineData(SoarMode.Off, 0)]
    public async Task Somebody_is_told_when_a_run_cannot_even_plan(SoarMode mode, int cards)
    {
        _kit.Config.Mode = mode;
        var ops = new Ops(_kit, Yes) { FailPlan = true };
        var input = Input(PlaybookTypes.RespondUser, Fixtures.Incident("identity-high"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => IncidentWorkflow.RunAsync(input, "inst", ops));
        await Assert.ThrowsAsync<InvalidOperationException>(() => IncidentWorkflow.RunAsync(input, "inst", ops));

        // Once, however often it's tried.
        Assert.Equal(cards, _kit.Notifications.Posted.Count);
        Assert.All(_kit.Notifications.Posted, p => Assert.Contains("did nothing", p.Card.ToJsonString(), StringComparison.Ordinal));
        Assert.All(_kit.Notifications.Posted, p => Assert.True(p.Priority));
        Assert.Empty(_kit.Identity.Calls);
    }

    [Fact]
    public async Task A_card_teams_did_not_take_is_reported_at_once_and_can_be_asked_again()
    {
        var input = Input(PlaybookTypes.RespondUser, Fixtures.Incident("identity-high"));
        // Even if it claims to be an approval as well.
        var ops = new Ops(_kit, Yes with { NotPosted = true });
        var outcomes = await IncidentWorkflow.RunAsync(input, "inst", ops);

        var step = Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Equal((ActionStatus.Failed, NotDoneCard.ApprovalRequestFailed), (step.Result.Status, step.Result.ErrorCode));
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled", StringComparison.Ordinal));
        Assert.Contains("nobody was asked", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);

        var again = new Ops(_kit, Yes);
        await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Fixtures.Incident("identity-high"), "second"), "second", again);
        Assert.Single(again.Asked);
        Assert.Contains($"enabled=False:{Kit.AliceId}", _kit.Identity.Calls);
    }

    // ----- Approval cards -----

    /// <summary>Going over the cap is what sends a long plan to approvers, so a long plan is exactly when the list matters.</summary>
    [Fact]
    public async Task Every_action_an_approver_approves_is_on_the_card()
    {
        var ops = new Ops(_kit, Yes);
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Crowd(30)), "inst", ops);

        Assert.Equal(90, outcomes.Count);
        Assert.Equal(90, ops.Asked.Sum(a => a.Steps.Count));
        Assert.Equal(Enumerable.Range(1, ops.Asked.Count), ops.Asked.Select(a => a.Card));
        Assert.All(_kit.ApprovalRequester.Requests, r =>
        {
            var card = r.Card.ToJsonString();
            Assert.InRange(card.Length, 1, 28_000);
            Assert.All(r.Request.Steps, s => Assert.Contains($"{s.ActionName} on {s.TargetId}", card, StringComparison.Ordinal));
        });
    }

    [Fact]
    public async Task Denying_one_card_only_stops_what_was_on_it()
    {
        var ops = new Ops(_kit, new ApprovalDecision(false, Kit.ApproverUpn), Yes);
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Crowd(10)), "inst", ops);

        Assert.Equal(2, ops.Asked.Count);
        Assert.Equal(ops.Asked[0].Steps, outcomes.Where(o => o.NotRun).Select(o => o.Step));
        Assert.Equal(ops.Asked[1].Steps, outcomes.Where(o => !o.NotRun).Select(o => o.Step));
    }

    /// <summary>The cards share one time limit. A card nobody has time to answer is only noise, and an answer to it would come too late.</summary>
    [Fact]
    public async Task The_next_card_isnt_posted_when_the_time_is_up()
    {
        var ops = new Ops(_kit, Yes) { AnswerTakes = _kit.Config.Approvals.HighSeverityTimeout };
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Crowd(10)), "inst", ops);

        var asked = Assert.Single(ops.Asked).Steps;
        Assert.Equal(asked, outcomes.Where(o => !o.NotRun).Select(o => o.Step));
        Assert.All(outcomes.Where(o => o.NotRun), o => Assert.Equal(GuardCodes.TimedOut, o.Result.ErrorCode));
        Assert.True(outcomes.Count > asked.Count);
    }

    [Fact]
    public async Task An_answer_that_arrives_twice_doesnt_approve_the_next_card()
    {
        var first = Yes with { CardId = "1.1" };
        var ops = new Ops(_kit, first, first, new ApprovalDecision(false, Kit.ApproverUpn) { CardId = "2.1" });
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Crowd(10)), "inst", ops);

        Assert.Equal(["1.1", "2.1"], ops.Asked.Select(a => a.CardId));
        Assert.Equal(ops.Asked[0].Steps, outcomes.Where(o => !o.NotRun).Select(o => o.Step));
        Assert.Equal(ops.Asked[1].Steps, outcomes.Where(o => o.NotRun).Select(o => o.Step));
    }

    [Fact]
    public async Task A_refused_answer_that_arrives_twice_doesnt_use_up_a_round()
    {
        var outsider = new ApprovalDecision(false, Kit.OutsiderUpn) { CardId = "1.1" };
        var ops = new Ops(_kit, outsider, outsider, outsider, Yes with { CardId = "1.2" });
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Crowd(2)), "inst", ops);

        Assert.Equal(["1.1", "1.2"], ops.Asked.Select(a => a.CardId));
        Assert.DoesNotContain(outcomes, o => o.NotRun);
    }

    [Fact]
    public void Recipients_are_counted_and_a_target_is_never_split_from_its_name()
    {
        var recipients = string.Join(',', Enumerable.Range(0, 200).Select(i => $"person{i}@contoso.com"));
        var step = new PlannedStep(ActionNames.SoftDeleteEmail, TargetKind.Email, "73ca4154-58d8-43d0-a890-08dc18c52e6d", ActionMode.RequiresApproval, "why",
            new Dictionary<string, string> { [SoftDeleteEmailAction.RecipientsParameter] = recipients });
        Assert.Contains("200 mailboxes (person0@contoso.com, person1@contoso.com, person2@contoso.com, ...)", SoarCards.DescribeStep(step), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("a$(calc)@evil.example", "'a$(calc)@evil.example'")]
    [InlineData("o'brien@evil.example", "'o''brien@evil.example'")]
    [InlineData("a\u2019;calc;\u2019@evil.example", "'a\u2019\u2019;calc;\u2019\u2019@evil.example'")]
    public void A_sender_cant_run_anything_in_the_command_people_paste(string sender, string quoted) => Assert.Equal(quoted, SoarCards.PowerShellQuote(sender));

    // ----- Approvers -----

    [Fact]
    public async Task Nobody_decides_on_an_app_consent_of_their_own()
    {
        var step = new PlannedStep(ActionNames.RevokeOAuthGrant, TargetKind.Grant, "grant-1", ActionMode.RequiresApproval, "why",
            new Dictionary<string, string> { [RevokeOAuthGrantAction.PrincipalIdParameter] = Kit.ApproverId });
        Assert.Equal(GuardCodes.SelfApproval, (await _kit.Approvals.ValidateAsync(Yes, [step], default)).Code);
    }

    [Fact]
    public async Task A_fault_in_the_approver_check_asks_again_instead_of_dropping_the_approval()
    {
        var failing = true;
        var ops = new Flaky(_kit, () => failing, () => failing = false);
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, Fixtures.Incident("identity-high")), "inst", ops);
        Assert.Equal(2, ops.Asked);
        Assert.Contains(outcomes, o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Succeeded);
    }

    private sealed class Flaky(Kit kit, Func<bool> failing, Action recover) : IWorkflowOperations
    {
        public int Asked { get; private set; }
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            Asked++;
            return kit.Workflow.RequestApprovalAsync(request, default);
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => Task.FromResult<ApprovalDecision?>(Yes);
        public async Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input)
        {
            kit.Directory.ThrowOnLookup = failing() ? new HttpRequestException("503") : null;
            var check = await kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);
            kit.Directory.ThrowOnLookup = null;
            recover();
            return check;
        }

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

    // ----- Twice, or not at all -----

    [Fact]
    public async Task Two_playbooks_that_plan_the_same_step_at_once_ask_about_it_once()
    {
        var incident = Fixtures.Incident("identity-high");
        var first = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident, "one"), default);
        // The first card isn't posted yet.
        var second = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident, "two"), default);
        Assert.Contains(first.Plan.Steps, s => s.ActionName == ActionNames.DisableUser);
        Assert.DoesNotContain(second.Plan.Steps, s => s.ActionName == ActionNames.DisableUser);
        Assert.Contains(second.Plan.Notes, n => n.Contains("already asked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_card_that_couldnt_be_posted_leaves_the_question_free()
    {
        var incident = Fixtures.Incident("identity-high");
        var plan = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident, "one"), default);
        // Building the card fails without steps to describe, as a Teams outage would when posting it.
        var request = new ApprovalRequest("one", Kit.IncidentArmId, "t", IncidentSeverity.High, plan.Plan.Steps, null!, TimeSpan.FromHours(1), "c") { Playbook = PlaybookTypes.RespondUser, Incident = plan.EnrichedIncident };
        await Assert.ThrowsAnyAsync<Exception>(() => _kit.Workflow.RequestApprovalAsync(request, default));
        var next = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident, "two"), default);
        Assert.Contains(next.Plan.Steps, s => s.ActionName == ActionNames.DisableUser);
    }

    [Fact]
    public async Task An_action_another_run_is_doing_right_now_isnt_done_again()
    {
        var action = _kit.Actions.Find(ActionNames.RevokeSessions);
        var request = Kit.Request(Kit.AliceId);
        var now = _kit.Time.GetUtcNow();
        Assert.True(await _kit.Idempotency.TryClaimAsync(action.KeyFor(request), "another-run", now, now.AddMinutes(10), default));

        var result = await action.ExecuteAsync(request, default);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.AlreadyPending), (result.Status, result.ErrorCode));
        Assert.Empty(_kit.Identity.Calls);

        // It crashed. Its claim runs out.
        _kit.Time.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(request, default)).Status);
    }

    [Fact]
    public async Task A_run_that_crashed_half_way_can_go_on()
    {
        var action = _kit.Actions.Find(ActionNames.RevokeSessions);
        var request = Kit.Request(Kit.AliceId);
        var now = _kit.Time.GetUtcNow();
        await _kit.Idempotency.TryClaimAsync(action.KeyFor(request), request.CorrelationId, now, now.AddMinutes(10), default);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(request, default)).Status);
    }

    /// <summary>Sessions revoked on Monday say nothing about the token stolen on Wednesday.</summary>
    [Theory]
    [InlineData(ActionNames.RevokeSessions, Kit.AliceId, 3, 5)]
    [InlineData(ActionNames.RunAvScan, Kit.Workstation, 3, 5)]
    [InlineData(ActionNames.IsolateDevice, Kit.Workstation, 23, 25)]
    [InlineData(ActionNames.DisableUser, Kit.AliceId, 23, 25)]
    public async Task Done_only_counts_for_a_while(string name, string target, int stillDone, int again)
    {
        var action = _kit.Actions.Find(name);
        var request = Kit.Request(target, Kit.ApproverUpn);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(request, default)).Status);
        _kit.Time.Advance(TimeSpan.FromHours(stillDone));
        Assert.Equal(ActionStatus.Duplicate, (await action.ExecuteAsync(request with { CorrelationId = "later" }, default)).Status);
        _kit.Time.Advance(TimeSpan.FromHours(again - stillDone));
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(request with { CorrelationId = "last" }, default)).Status);
    }

    [Fact]
    public async Task Mailboxes_found_later_are_cleaned_up_too()
    {
        var action = _kit.Actions.Find(ActionNames.SoftDeleteEmail);
        ActionRequest To(string recipients) => Kit.Request("73ca4154-58d8-43d0-a890-08dc18c52e6d", parameters: new Dictionary<string, string> { [SoftDeleteEmailAction.RecipientsParameter] = recipients });
        await action.ExecuteAsync(To("a@contoso.com"), default);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(To("b@contoso.com,a@contoso.com") with { CorrelationId = "second" }, default)).Status);
        Assert.Equal(ActionStatus.Duplicate, (await action.ExecuteAsync(To("A@contoso.com,b@contoso.com") with { CorrelationId = "later" }, default)).Status);
    }

    [Fact]
    public async Task Raising_the_severity_again_isnt_the_same_change()
    {
        var action = _kit.Actions.Find(ActionNames.SetIncidentSeverity);
        ActionRequest To(string severity) => Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [SetIncidentSeverityAction.SeverityParameter] = severity });
        await action.ExecuteAsync(To("Medium"), default);
        await action.ExecuteAsync(To("High"), default);
        Assert.Equal([IncidentSeverity.Medium, IncidentSeverity.High], _kit.Incidents.Severities.Select(s => s.Severity));
    }

    // ----- What the kit didn't do, it can't undo -----

    [Fact]
    public async Task An_account_that_was_already_disabled_isnt_the_kits_to_enable()
    {
        _kit.Directory.AddUser(Kit.AliceId, Kit.AliceUpn, enabled: false);
        var result = await _kit.Actions.Find(ActionNames.DisableUser).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.AlreadySet), (result.Status, result.ErrorCode));
        Assert.Empty(await _kit.History.ListAsync(Kit.IncidentArmId, default));
    }

    [Theory]
    [InlineData("Allowed", "Our supplier's installer", false)]
    [InlineData("BlockAndRemediate", "SOAR block: FileSha1", true)]
    public async Task The_clients_own_indicator_isnt_replaced(string existingAction, string title, bool submitted)
    {
        const string Sha1 = "87662bc3d60e4200ceaf7aae249d1c343f4b83c9";
        _kit.Defender.Existing[Sha1] = new ExistingIndicator("9", existingAction, title);
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(
            Kit.Request(Sha1, parameters: new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = nameof(IndicatorType.FileSha1) }), default);
        Assert.Equal(submitted ? ActionStatus.Succeeded : ActionStatus.Skipped, result.Status);
        Assert.Equal(submitted ? 1 : 0, _kit.Defender.Indicators.Count);
    }

    // ----- Who an alert is about -----

    [Fact]
    public async Task When_sentinel_lists_no_alerts_nobody_is_acted_on_without_asking()
    {
        var incident = Fixtures.Incident("identity-high") with { Alerts = [], AlertCount = 3 };
        var plan = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident), default);
        Assert.NotEmpty(plan.Plan.Steps);
        Assert.All(plan.Plan.Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Contains(plan.Plan.Notes, n => n.Contains("listed none of them", StringComparison.Ordinal));
    }

    [Fact]
    public async Task When_it_isnt_known_which_alerts_a_playbook_is_for_it_asks()
    {
        var incident = Fixtures.Incident("merged");
        var plan = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondUser, incident) with { AlertIds = [.. incident.Alerts.Select(a => a.Id)], Unsure = true }, default);
        Assert.NotEmpty(plan.Plan.Steps);
        Assert.All(plan.Plan.Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
    }

    // ----- A pilot group -----

    private const string PilotGroup = "0c0c0c0c-1111-2222-3333-444444444444";

    /// <summary>The setting was in the schema and the go-live steps, and nothing read it.</summary>
    [Fact]
    public async Task With_a_pilot_group_only_its_members_are_acted_on()
    {
        _kit.Config.Pilot.UserGroupId = PilotGroup;
        _kit.Directory.AddToGroup(PilotGroup, Kit.BobId);
        var incident = Fixtures.Incident("identity-high") with { Accounts = [new AccountEntity(Kit.AliceUpn, Kit.AliceId), new AccountEntity(Kit.BobUpn, Kit.BobId)] };
        var ops = new Ops(_kit, Yes);
        var outcomes = await IncidentWorkflow.RunAsync(Input(PlaybookTypes.RespondUser, incident), "inst", ops);

        Assert.All(outcomes.Where(o => o.Step.TargetId == Kit.AliceId), o => Assert.Equal(ActionStatus.DryRun, o.Result.Status));
        Assert.All(outcomes.Where(o => o.Step.TargetId == Kit.BobId), o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.Contains(Kit.AliceId, StringComparison.Ordinal));
        Assert.All(ops.Asked.SelectMany(a => a.Steps), s => Assert.Equal(Kit.BobId, s.TargetId));
        Assert.Contains("Outside the pilot group", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ActionNames.IsolateDevice, TargetKind.Device, Kit.Workstation, null, false)]
    [InlineData(ActionNames.IsolateDevice, TargetKind.Device, Kit.TaggedServer, null, true)]
    [InlineData(ActionNames.SoftDeleteEmail, TargetKind.Email, "73ca4154-58d8-43d0-a890-08dc18c52e6d", "bob@contoso.com", true)]
    [InlineData(ActionNames.SoftDeleteEmail, TargetKind.Email, "73ca4154-58d8-43d0-a890-08dc18c52e6d", "bob@contoso.com,alice@contoso.com", false)]
    [InlineData(ActionNames.BlockIndicator, TargetKind.Indicator, "evil.example", null, false)]
    [InlineData(ActionNames.CloseIncident, TargetKind.Incident, Kit.IncidentArmId, null, false)]
    [InlineData(ActionNames.TagIncident, TargetKind.Incident, Kit.IncidentArmId, null, true)]
    public async Task What_counts_as_in_the_pilot(string action, TargetKind kind, string target, string? recipients, bool covered)
    {
        _kit.Config.Pilot.UserGroupId = PilotGroup;
        _kit.Config.Pilot.DeviceTag = "soar-no-isolate";
        _kit.Directory.AddToGroup(PilotGroup, Kit.BobId);
        var step = new PlannedStep(action, kind, target, ActionMode.Auto, "why", recipients is null ? null : new Dictionary<string, string> { [SoftDeleteEmailAction.RecipientsParameter] = recipients });
        Assert.Equal(covered ? null : SoarMode.DryRun, Assert.Single((await Pilot().ApplyAsync(new ResponsePlan("p", [step], []), default)).Steps).ModeCap);
    }

    [Fact]
    public async Task Not_being_able_to_check_means_not_in_the_pilot()
    {
        _kit.Config.Pilot.UserGroupId = PilotGroup;
        _kit.Directory.AddToGroup(PilotGroup, Kit.BobId).ThrowOnLookup = new HttpRequestException("503");
        var plan = new ResponsePlan("p", [new PlannedStep(ActionNames.RevokeSessions, TargetKind.User, Kit.BobId, ActionMode.Auto, "why", ModeCap: SoarMode.Off)], []);
        // And it never loosens a playbook that's stricter already.
        Assert.Equal(SoarMode.Off, Assert.Single((await Pilot().ApplyAsync(plan, default)).Steps).ModeCap);
        Assert.Equal(SoarMode.DryRun, Assert.Single((await Pilot().ApplyAsync(plan with { Steps = [plan.Steps[0] with { ModeCap = null }] }, default)).Steps).ModeCap);
    }

    private PilotScope Pilot() => new(_kit.Directory, _kit.Defender, _kit.Options, Microsoft.Extensions.Logging.Abstractions.NullLogger<PilotScope>.Instance);

    // ----- "Nothing found" means "looked" -----

    [Fact]
    public async Task Inbox_rules_are_checked_for_everyone_or_it_says_for_whom_they_werent()
    {
        var rule = FakeMailboxRules.Rule("r", "x", forwardTo: ["thief@evil.example"]);
        _kit.MailboxRules.Rules["user6@contoso.com"] = [rule];
        var seven = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondInboxRule, Crowd(7), "seven"), default);
        Assert.Equal("user6@contoso.com", Assert.Single(seven.Plan.Steps).TargetId);

        _kit.MailboxRules.Rules.Clear();
        var many = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondInboxRule, Crowd(51), "many"), default);
        Assert.Contains(many.Plan.Notes, n => n.Contains("Not checked: user50@contoso.com.", StringComparison.Ordinal));
        Assert.DoesNotContain("No suspicious inbox rules found.", many.Plan.Notes);
    }

    [Fact]
    public async Task One_unreadable_mailbox_doesnt_hide_a_bad_rule_in_another()
    {
        _kit.MailboxRules.Unreadable.Add("user0@contoso.com");
        _kit.MailboxRules.Rules["user2@contoso.com"] = [FakeMailboxRules.Rule("r", "x", forwardTo: ["thief@evil.example"])];
        var found = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondInboxRule, Crowd(3), "found"), default);
        Assert.Equal("user2@contoso.com", Assert.Single(found.Plan.Steps).TargetId);
        Assert.Contains(found.Plan.Notes, n => n.StartsWith("The inbox rules of user0@contoso.com couldn't all be read", StringComparison.Ordinal));

        _kit.MailboxRules.Rules.Clear();
        var clean = await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondInboxRule, Crowd(3), "clean"), default);
        Assert.Contains("No suspicious inbox rules found in the mailboxes that were checked.", clean.Plan.Notes);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 2)]
    [InlineData(7, 3)]
    public async Task When_no_mailbox_can_be_read_nothing_is_called_clean(int people, int tried)
    {
        _kit.MailboxRules.Unreadable.UnionWith(Enumerable.Range(0, people).Select(i => $"user{i}@contoso.com"));
        var plan = (await _kit.Workflow.PlanAsync(Input(PlaybookTypes.RespondInboxRule, Crowd(people), "none"), default)).Plan;

        Assert.Equal(tried, _kit.MailboxRules.Listed.Count);
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.StartsWith("Inbox rules couldn't be listed, so nothing was checked.", StringComparison.Ordinal));
        Assert.DoesNotContain(plan.Notes, n => n.StartsWith("No suspicious", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_comment_that_has_to_be_retried_doesnt_write_the_audit_rows_again()
    {
        var input = Input(PlaybookTypes.RespondUser, Fixtures.Incident("identity-high"));
        await IncidentWorkflow.RunAsync(input, "inst", new Ops(_kit, new ApprovalDecision(false, Kit.ApproverUpn)));
        var denied = _kit.Audit.Records.Count(r => r.Decision == $"skip:{GuardCodes.Denied}");
        var step = new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "why");
        await _kit.Workflow.WriteBackAsync(new(input, new ResponsePlan("p", [step], []), SoarMode.Enforce, [new(step, ActionResult.Skipped("no", GuardCodes.Denied), NotRun: true)]), default);
        Assert.Equal((1, 1), (denied, _kit.Audit.Records.Count(r => r.Decision == $"skip:{GuardCodes.Denied}")));
    }

    // ----- Protected devices -----

    [Theory]
    [InlineData("srv01.corp.contoso.com", "srv01", GuardCodes.Protected)]
    [InlineData("srv01", "srv01.corp.contoso.com", GuardCodes.Protected)]
    [InlineData("srv01.corp.contoso.com", null, GuardCodes.GuardError)]
    [InlineData("srv01.corp.contoso.com", "srv010", null)]
    [InlineData("srv01.corp.contoso.com", "srv01.other.example", null)]
    public async Task A_protected_device_is_recognised_by_either_form_of_its_name(string configured, string? reported, string? code)
    {
        _kit.Config.ProtectedDevices.Devices = [configured];
        _kit.Defender.AddMachine(Kit.Workstation, reported);
        Assert.Equal(code, (await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Code);
    }
}
