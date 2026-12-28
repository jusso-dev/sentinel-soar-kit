using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// Runs the orchestration logic end to end over fakes. <see cref="InProcessOperations"/> plays the part of
/// the Durable runtime: activities call WorkflowServices directly and the approval wait returns a scripted
/// decision.
/// </summary>
public class IncidentWorkflowTests
{
    private readonly Kit _kit = new();

    private sealed class InProcessOperations(Kit kit, params ApprovalDecision?[] decisions) : IWorkflowOperations
    {
        private int _next;
        public List<ApprovalRequest> ApprovalRequests { get; } = [];
        public TimeSpan? WaitedFor { get; private set; }
        public string? FailStep { get; init; }
        public bool FailApprovalRequest { get; init; }
        public bool FailWriteBack { get; init; }
        public Action? WhileWaiting { get; init; }
        public Action? WhileAsking { get; set; }

        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);

        public Task<ActionResult> RunStepAsync(RunStepInput input) =>
            input.Step.ActionName == FailStep
                ? throw new InvalidOperationException("activity host crashed")
                : kit.Workflow.RunStepAsync(input, default);

        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            if (FailApprovalRequest)
            {
                throw new HttpRequestException("Logic App down");
            }

            ApprovalRequests.Add(request);
            WhileAsking?.Invoke();
            return Task.CompletedTask;
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
        {
            WaitedFor = timeout;
            WhileWaiting?.Invoke();
            return Task.FromResult(_next < decisions.Length ? decisions[_next++] : null);
        }

        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) =>
            kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);

        public Task AuditNotRunAsync(WriteBackInput input) => kit.Workflow.AuditNotRunAsync(input, default);
        public Task WriteBackAsync(WriteBackInput input) =>
            FailWriteBack ? throw new HttpRequestException("Sentinel down") : kit.Workflow.WriteBackAsync(input, default);
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => kit.Workflow.ConfirmAsync(input, default);
        public Task WriteConfirmationAsync(WriteBackInput input) => kit.Workflow.WriteConfirmationAsync(input, default);
        public Task DelayAsync(TimeSpan delay)
        {
            kit.Time.Advance(delay);
            return Task.CompletedTask;
        }

        public DateTimeOffset UtcNow => kit.Time.GetUtcNow();
    }

    private async Task<(IReadOnlyList<StepOutcome> Outcomes, InProcessOperations Ops)> Run(
        string fixture, string playbook, ApprovalDecision? decision = null, string correlation = "corr-wf")
    {
        var ops = new InProcessOperations(_kit, decision);
        var input = new WorkflowInput(Fixtures.Incident(fixture), playbook, correlation);
        var outcomes = await IncidentWorkflow.RunAsync(input, "inst-1", ops);
        return (outcomes, ops);
    }

    private static readonly ApprovalDecision Approved = new(true, Kit.ApproverUpn, "ok");

    [Fact]
    public async Task High_identity_incident_with_approval_runs_everything()
    {
        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser, Approved);

        Assert.Equal(
        [
            $"revoke:{Kit.AliceId}",
            $"confirm:{Kit.AliceId}",
            $"enabled=False:{Kit.AliceId}",
        ], _kit.Identity.Calls);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));

        var request = Assert.Single(ops.ApprovalRequests);
        Assert.Equal("inst-1", request.InstanceId);
        Assert.Equal(TimeSpan.FromMinutes(30), request.Timeout);
        Assert.Equal(ActionNames.DisableUser, Assert.Single(request.Steps).ActionName);
        Assert.Null(outcomes[0].ApprovedBy);
        Assert.Equal(Kit.ApproverUpn, outcomes[2].ApprovedBy);
    }

    [Fact]
    public async Task Writes_one_comment_and_tags_at_the_end()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);

        var (incident, comment) = Assert.Single(_kit.Incidents.Comments);
        Assert.EndsWith("a1b2c3d4-0001-4000-8000-000000000001", incident, StringComparison.Ordinal);
        Assert.Contains("disable-user", comment, StringComparison.Ordinal);
        Assert.Equal(["soar-actioned", "soar-approved-by:approver@contoso.com"], Assert.Single(_kit.Incidents.Labels).Labels);
    }

    [Fact]
    public async Task Approval_timeout_takes_no_disruptive_action()
    {
        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser, decision: null);

        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
        var disable = Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Equal(GuardCodes.TimedOut, disable.Result.ErrorCode);
        Assert.Contains("soar-skipped:timed-out", Assert.Single(_kit.Incidents.Labels).Labels);
        Assert.Equal(TimeSpan.FromMinutes(30), ops.WaitedFor);
    }

    [Fact]
    public async Task A_time_out_on_a_high_incident_posts_a_priority_card_that_says_what_was_not_done()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, decision: null);

        var (card, priority, _) = Assert.Single(_kit.Notifications.Posted, p => IsUndecided(p.Card));
        Assert.True(priority);
        var text = card.ToJsonString();
        Assert.Contains("PRIORITY: nobody decided on a High incident", text, StringComparison.Ordinal);
        Assert.Contains("decided within 30 minutes", text, StringComparison.Ordinal);
        Assert.Contains("disable-user", text, StringComparison.Ordinal);
        // Already done without an approval, so it isn't listed as not done.
        Assert.DoesNotContain("revoke-sessions", text, StringComparison.Ordinal);
        Assert.Contains(_kit.Audit.Records, r => r.Action == ActionNames.NotifyTeams && r.Result == "Succeeded");
    }

    [Fact]
    public async Task A_time_out_on_a_medium_incident_goes_to_the_normal_channel()
    {
        await Run("identity-medium", PlaybookTypes.RespondUser, decision: null);
        Assert.False(Assert.Single(_kit.Notifications.Posted, p => IsUndecided(p.Card)).Priority);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_decision_either_way_posts_no_undecided_card(bool approved)
    {
        await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(approved, Kit.ApproverUpn));
        Assert.DoesNotContain(_kit.Notifications.Posted, p => IsUndecided(p.Card));
    }

    [Fact]
    public async Task Each_run_posts_its_own_undecided_card_once()
    {
        foreach (var run in new[] { "run-1", "run-1", "run-2" })
        {
            await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, run), "i", new InProcessOperations(_kit, (ApprovalDecision?)null));
            // Past the first card's time limit, or the plan leaves out what approvers were already asked.
            _kit.Time.Advance(TimeSpan.FromHours(1));
        }

        Assert.Equal(2, _kit.Notifications.Posted.Count(p => IsUndecided(p.Card)));
    }

    [Fact]
    public async Task The_undecided_card_goes_out_even_when_the_comment_fails()
    {
        var ops = new InProcessOperations(_kit, (ApprovalDecision?)null) { FailWriteBack = true };
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops));
        Assert.Single(_kit.Notifications.Posted, p => IsUndecided(p.Card));
    }

    [Fact]
    public async Task Switching_off_while_waiting_posts_no_undecided_card()
    {
        var ops = new InProcessOperations(_kit, (ApprovalDecision?)null) { WhileWaiting = () => _kit.Config.Mode = SoarMode.Off };
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);
        Assert.DoesNotContain(_kit.Notifications.Posted, p => IsUndecided(p.Card));
    }

    private static WorkflowInput OnGlobalAdmin(string correlation) => new(
        Fixtures.Incident("identity-high") with { Severity = IncidentSeverity.Medium, Accounts = [new(Kit.GlobalAdminUpn, Kit.GlobalAdminId)] },
        PlaybookTypes.RespondUser, correlation);

    [Fact]
    public async Task A_protected_account_posts_a_priority_card_whatever_the_severity()
    {
        await IncidentWorkflow.RunAsync(OnGlobalAdmin("c"), "i", new InProcessOperations(_kit, Approved));

        Assert.Empty(_kit.Identity.Calls);
        var (card, priority, _) = Assert.Single(_kit.Notifications.Posted);
        Assert.True(priority);
        var text = card.ToJsonString();
        Assert.Contains("PRIORITY: an incident involves a protected account or device", text, StringComparison.Ordinal);
        Assert.Contains("Protected: User holds a protected directory role. revoke-sessions", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Nobody_is_asked_to_approve_what_would_be_refused()
    {
        var high = OnGlobalAdmin("c");
        high = high with { Incident = high.Incident with { Severity = IncidentSeverity.High, Accounts = [.. high.Incident.Accounts, new(Kit.AliceUpn, Kit.AliceId)] } };
        var ops = new InProcessOperations(_kit, Approved);
        var outcomes = await IncidentWorkflow.RunAsync(high, "i", ops);

        // Only the account that can be acted on is on the card.
        Assert.Equal([Kit.AliceId], Assert.Single(ops.ApprovalRequests).Steps.Select(s => s.TargetId));
        var refused = Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser && o.Step.TargetId == Kit.GlobalAdminId);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.Protected, null), (refused.Result.Status, refused.Result.ErrorCode, refused.ApprovedBy));
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.Contains(Kit.GlobalAdminId, StringComparison.Ordinal));
        // Audited, tagged and on the card like any other refusal, so the rule on protected targets still sees it.
        Assert.Equal("skip:protected", _kit.Audit.Records.Single(r => r.Action == ActionNames.DisableUser && r.Target == Kit.GlobalAdminId).Decision);
        Assert.Contains("soar-skipped:protected", Assert.Single(_kit.Incidents.Labels).Labels);
        Assert.Contains("disable-user", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_check_that_fails_while_planning_still_asks_and_is_made_again_before_acting()
    {
        _kit.Config.Mode = SoarMode.ApprovalOnly;
        var ops = new InProcessOperations(_kit, Approved);
        _kit.Directory.ThrowOnLookup = new HttpRequestException("Graph down");
        ops.WhileAsking = () => _kit.Directory.ThrowOnLookup = null;
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        Assert.NotEmpty(Assert.Single(ops.ApprovalRequests).Steps);
        Assert.Contains($"revoke:{Kit.AliceId}", _kit.Identity.Calls);
    }

    [Fact]
    public async Task Someone_protected_after_the_plan_is_still_refused()
    {
        var ops = new InProcessOperations(_kit, Approved) { WhileWaiting = () => _kit.Directory.AddToGroup(Kit.ProtectedGroupId, Kit.AliceId) };
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);
        Assert.Equal(GuardCodes.Protected, outcomes.Single(o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_priority_card_is_emailed_to_on_call_too()
    {
        _kit.Config.OnCall.EmailTo = ["oncall@msp.example", "not an address", "ONCALL@msp.example"];
        await IncidentWorkflow.RunAsync(OnGlobalAdmin("c"), "i", new InProcessOperations(_kit, Approved));

        var email = Assert.Single(_kit.Notifications.Posted).Email!;
        Assert.Equal(["oncall@msp.example"], email.To);
        Assert.StartsWith("SOAR PRIORITY: Medium incident: ", email.Subject, StringComparison.Ordinal);
        Assert.Contains("<h2>PRIORITY: an incident involves a protected account or device: ", email.Html, StringComparison.Ordinal);
        Assert.Contains("<li>Protected: User holds a protected directory role. revoke-sessions", email.Html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_normal_card_is_not_emailed_to_on_call()
    {
        _kit.Config.OnCall.EmailTo = ["oncall@msp.example"];
        await Run("identity-medium", PlaybookTypes.RespondUser, decision: null);
        var (_, priority, email) = Assert.Single(_kit.Notifications.Posted);
        Assert.False(priority);
        Assert.Null(email);
    }

    [Fact]
    public async Task A_break_glass_sign_in_is_emailed_to_on_call()
    {
        _kit.Config.OnCall.EmailTo = ["oncall@msp.example"];
        var incident = Fixtures.Incident("identity-high") with { Labels = [IncidentLabels.BreakGlass] };
        await IncidentWorkflow.RunAsync(new WorkflowInput(incident, PlaybookTypes.Notify, "c"), "i", new InProcessOperations(_kit, Approved));
        Assert.Contains("PRIORITY: break-glass account sign-in", Assert.Single(_kit.Notifications.Posted, p => p.Priority).Email!.Html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Alerts_joining_the_incident_do_not_repeat_the_protected_card()
    {
        foreach (var run in new[] { "run-1", "run-2" })
        {
            await IncidentWorkflow.RunAsync(OnGlobalAdmin(run), "i", new InProcessOperations(_kit, Approved, Approved));
            _kit.Time.Advance(TimeSpan.FromHours(6));
        }

        Assert.Single(_kit.Notifications.Posted);

        // Another protected account on the same incident is news.
        var both = OnGlobalAdmin("run-3");
        await IncidentWorkflow.RunAsync(
            both with { Incident = both.Incident with { Accounts = [.. both.Incident.Accounts, new(Kit.BreakGlassUpn, Kit.BreakGlassId)] } },
            "i", new InProcessOperations(_kit, Approved, Approved));
        Assert.Equal(2, _kit.Notifications.Posted.Count);
    }

    [Fact]
    public async Task A_failed_action_posts_a_card_that_says_to_check_it()
    {
        var ops = new InProcessOperations(_kit, Approved) { FailStep = ActionNames.RevokeSessions };
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        var (card, priority, _) = Assert.Single(_kit.Notifications.Posted);
        Assert.True(priority);
        var text = System.Text.RegularExpressions.Regex.Unescape(card.ToJsonString());
        Assert.Contains("PRIORITY: not everything was done on a High incident", text, StringComparison.Ordinal);
        Assert.Contains("Check whether they took effect", text, StringComparison.Ordinal);
        Assert.Contains("Failed: revoke-sessions didn't complete", text, StringComparison.Ordinal);
        Assert.DoesNotContain("disable-user", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_run_that_does_everything_posts_no_card()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        Assert.Empty(_kit.Notifications.Posted);
    }

    private async Task<DateTimeOffset> Isolate(string correlation = "c")
    {
        var started = _kit.Time.GetUtcNow();
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("device-malware"), PlaybookTypes.RespondDevice, correlation), "i", new InProcessOperations(_kit, Approved));
        return started;
    }

    private int Isolations => _kit.Defender.Calls.Count(c => c.StartsWith("isolate:", StringComparison.Ordinal));

    [Fact]
    public async Task An_isolation_that_takes_effect_is_confirmed_in_a_second_comment()
    {
        var started = await Isolate();

        Assert.Equal(2, _kit.Incidents.Comments.Count);
        Assert.Contains("submitted (status Pending)", _kit.Incidents.Comments[0].Message, StringComparison.Ordinal);
        Assert.Contains("Isolate confirmed by Defender", _kit.Incidents.Comments[1].Message, StringComparison.Ordinal);
        // Only the isolation: a scan or a package contains nothing.
        Assert.Equal(1, _kit.Defender.Looks);
        Assert.Equal(TimeSpan.FromMinutes(1), _kit.Time.GetUtcNow() - started);
        Assert.Empty(_kit.Notifications.Posted);
    }

    [Theory]
    [InlineData("10.8.0.12", true)]
    [InlineData("10.9.0.12", false)]
    public async Task The_approval_card_warns_when_a_device_to_isolate_is_on_the_vpn(string address, bool warns)
    {
        _kit.Config.Enrichment.VpnRanges = ["not a range", "10.8.0.0/16"];
        var id = Fixtures.Incident("device-malware").Hosts[0].MachineId!;
        _kit.Defender.Machines[id] = _kit.Defender.Machines[id] with { IpAddresses = ["192.0.2.4", address] };
        var ops = new InProcessOperations(_kit, Approved);
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("device-malware"), PlaybookTypes.RespondDevice, "c"), "i", ops);

        var card = Soar.Core.Cards.SoarCards.Approval(Assert.Single(ops.ApprovalRequests)).ToJsonString();
        Assert.Equal(warns, card.Contains($"is on the VPN ({address})", StringComparison.Ordinal));
        Assert.Contains("https://security.microsoft.com/action-center/history", _kit.Incidents.Comments[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_run_that_touched_no_device_or_email_does_not_mention_the_action_centre()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        Assert.DoesNotContain("action-center", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_isolation_still_pending_after_15_minutes_posts_a_card_and_can_still_be_undone()
    {
        _kit.Defender.StatusOnLook = _ => "Pending";
        var started = await Isolate();

        Assert.Equal(3, _kit.Defender.Looks);
        Assert.Equal(TimeSpan.FromMinutes(15), _kit.Time.GetUtcNow() - started);
        Assert.Contains("hasn't confirmed it", System.Net.WebUtility.HtmlDecode(_kit.Incidents.Comments[1].Message), StringComparison.Ordinal);
        var text = System.Text.RegularExpressions.Regex.Unescape(Assert.Single(_kit.Notifications.Posted).Card.ToJsonString());
        Assert.Contains("Not confirmed: isolate-device", text, StringComparison.Ordinal);
        Assert.Contains("until then it isn't contained", text, StringComparison.Ordinal);
        // Defender still means to do it, so nobody is told to do it by hand.
        Assert.DoesNotContain("do it in the Defender or Entra portal", text, StringComparison.Ordinal);
        Assert.Contains(await _kit.History.ListAsync(Fixtures.Incident("device-malware").IncidentArmId, default), r => r.ActionName == ActionNames.IsolateDevice);
    }

    [Theory]
    [InlineData("Failed")]
    [InlineData("TimeOut")]
    [InlineData("Cancelled")]
    public async Task An_isolation_that_ends_badly_is_reported_and_can_run_again(string status)
    {
        _kit.Defender.StatusOnLook = look => look == 1 ? "InProgress" : status;
        await Isolate();

        var text = System.Text.RegularExpressions.Regex.Unescape(Assert.Single(_kit.Notifications.Posted).Card.ToJsonString());
        Assert.Contains($"Failed: Defender accepted Isolate, but it ended as {status}.", text, StringComparison.Ordinal);
        Assert.Contains(_kit.Incidents.Labels, l => l.Labels.Contains("soar-failed"));
        var row = _kit.Audit.Records.Last(r => r.Action == ActionNames.IsolateDevice);
        Assert.Equal(("Failed", "not-applied", "confirm", Kit.ApproverUpn), (row.Result, row.ErrorCode, row.Decision, row.ApprovedBy));
        Assert.DoesNotContain(await _kit.History.ListAsync(Fixtures.Incident("device-malware").IncidentArmId, default), r => r.ActionName == ActionNames.IsolateDevice);

        // It isn't "already done", so a later alert on the incident may isolate the device.
        _kit.Defender.StatusOnLook = _ => "Succeeded";
        _kit.Time.Advance(TimeSpan.FromHours(1));
        await Isolate("later");
        Assert.Equal(2, Isolations);
    }

    // Review findings: each of these left somebody thinking a device was contained, or not told.
    [Fact]
    public async Task An_isolation_is_followed_up_even_when_the_first_comment_fails()
    {
        _kit.Defender.StatusOnLook = _ => "Failed";
        var ops = new InProcessOperations(_kit, Approved) { FailWriteBack = true };
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("device-malware"), PlaybookTypes.RespondDevice, "c"), "i", ops));

        Assert.Equal(1, _kit.Defender.Looks);
        var cards = _kit.Notifications.Posted.Select(p => p.Card.ToJsonString()).ToList();
        Assert.Equal(2, cards.Count);
        Assert.Contains("ended as Failed", cards[0], StringComparison.Ordinal);

        // The other says what was done, because the incident doesn't. The isolation wasn't.
        Assert.Contains("comment on it", cards[1], StringComparison.Ordinal);
        Assert.Contains("run-av-scan", cards[1], StringComparison.Ordinal);
        Assert.DoesNotContain("isolate-device", cards[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_isolation_that_fails_hours_later_is_not_called_already_done()
    {
        _kit.Defender.StatusOnLook = _ => "Pending";
        await Isolate();

        // The device comes back and the isolation fails, with nobody watching. Then the incident gains an alert.
        _kit.Defender.StatusOnLook = _ => "Failed";
        _kit.Time.Advance(TimeSpan.FromHours(1));
        await Isolate("later");
        Assert.Equal(2, Isolations);
    }

    [Fact]
    public async Task An_isolation_still_pending_is_not_asked_for_again()
    {
        _kit.Defender.StatusOnLook = _ => "Pending";
        await Isolate();
        _kit.Time.Advance(TimeSpan.FromHours(1));
        await Isolate("later");
        Assert.Equal(1, Isolations);
    }

    [Fact]
    public async Task A_release_during_the_wait_is_not_reported_as_an_isolation_that_failed()
    {
        // Defender cancels a pending isolation when it's released, which the first run then sees.
        _kit.Defender.StatusOnLook = _ =>
        {
            var record = _kit.History.ListAsync(Fixtures.Incident("device-malware").IncidentArmId, default).Result.Single(r => r.ActionName == ActionNames.IsolateDevice);
            Assert.True(_kit.Actions.TryGet(ActionNames.IsolateDevice, out var action));
            action.RollbackAsync(record, default, Kit.ApproverUpn).Wait();
            _kit.Defender.StatusOnLook = _ => "Cancelled";
            return "Pending";
        };
        await Isolate();
        Assert.Empty(_kit.Notifications.Posted);
        Assert.Contains("Undone or done again since", _kit.Incidents.Comments[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Each_approved_attempt_that_fails_gets_its_own_card()
    {
        await Isolate();
        _kit.Defender.StatusOnLook = _ => "Failed";
        await Undo("undo-1");
        await Undo("undo-2");
        Assert.Equal(2, _kit.Notifications.Posted.Count);
    }

    [Fact]
    public async Task On_call_is_emailed_once_while_teams_is_down_and_the_card_is_tried_again()
    {
        _kit.Config.OnCall.EmailTo = ["oncall@msp.example"];
        _kit.Notifications.Throw = new Soar.Core.Abstractions.CardNotPostedException("Teams down");
        foreach (var run in new[] { "run-1", "run-2", "run-3" })
        {
            await IncidentWorkflow.RunAsync(OnGlobalAdmin(run), "i", new InProcessOperations(_kit, Approved));
        }

        Assert.Single(_kit.Notifications.Emailed);

        _kit.Notifications.Throw = null;
        await IncidentWorkflow.RunAsync(OnGlobalAdmin("run-4"), "i", new InProcessOperations(_kit, Approved));
        Assert.Null(Assert.Single(_kit.Notifications.Posted).Email);
    }

    [Fact]
    public async Task On_call_is_emailed_again_when_the_first_email_never_left()
    {
        _kit.Config.OnCall.EmailTo = ["oncall@msp.example"];
        _kit.Notifications.Throw = new HttpRequestException("workflow unreachable");
        await IncidentWorkflow.RunAsync(OnGlobalAdmin("run-1"), "i", new InProcessOperations(_kit, Approved));
        _kit.Notifications.Throw = null;
        await IncidentWorkflow.RunAsync(OnGlobalAdmin("run-2"), "i", new InProcessOperations(_kit, Approved));
        Assert.NotNull(Assert.Single(_kit.Notifications.Posted).Email);
    }

    private Task Undo(string correlation) =>
        IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("device-malware"), PlaybookTypes.RespondUndo, correlation), "u", new InProcessOperations(_kit, Approved));

    private async Task<bool> CanUndoIsolation() =>
        (await _kit.History.ListAsync(Fixtures.Incident("device-malware").IncidentArmId, default)).Any(r => r.ActionName == ActionNames.IsolateDevice);

    [Fact]
    public async Task A_release_that_takes_effect_is_confirmed_and_no_longer_offered()
    {
        await Isolate();
        await Undo("undo-1");
        Assert.Contains("Undoing Isolate confirmed by Defender", _kit.Incidents.Comments[^1].Message, StringComparison.Ordinal);
        Assert.False(await CanUndoIsolation());
        Assert.Empty(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task A_release_that_fails_is_reported_and_offered_again()
    {
        await Isolate();
        _kit.Defender.StatusOnLook = _ => "Failed";
        await Undo("undo-1");

        var (card, priority, _) = Assert.Single(_kit.Notifications.Posted);
        Assert.False(priority);
        var text = System.Text.RegularExpressions.Regex.Unescape(card.ToJsonString());
        Assert.Contains("Defender accepted undoing Isolate, but it ended as Failed.", text, StringComparison.Ordinal);
        Assert.Contains("run the undo playbook again", text, StringComparison.Ordinal);
        var row = _kit.Audit.Records.Last(r => r.Action == ActionNames.IsolateDevice + ":rollback");
        Assert.Equal(("Failed", "not-applied", "confirm", Kit.ApproverUpn), (row.Result, row.ErrorCode, row.Decision, row.ApprovedBy));
        // The device is still isolated, so there's still something to undo.
        Assert.True(await CanUndoIsolation());

        _kit.Defender.StatusOnLook = _ => "Succeeded";
        await Undo("undo-2");
        Assert.Equal(2, _kit.Defender.Calls.Count(c => c.StartsWith("unisolate:", StringComparison.Ordinal)));
        Assert.False(await CanUndoIsolation());
    }

    [Fact]
    public async Task A_release_still_pending_says_the_device_stays_as_it_is()
    {
        await Isolate();
        _kit.Defender.StatusOnLook = _ => "Pending";
        await Undo("undo-1");
        var text = System.Text.RegularExpressions.Regex.Unescape(Assert.Single(_kit.Notifications.Posted).Card.ToJsonString());
        Assert.Contains("until then it stays as it is", text, StringComparison.Ordinal);
        Assert.DoesNotContain("isn't contained", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Not_being_able_to_look_counts_as_not_confirmed()
    {
        _kit.Defender.StatusOnLook = look => look == 1 ? throw new HttpRequestException("Defender down") : null;
        await Isolate();
        Assert.Contains("Not confirmed: isolate-device", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_run_without_device_containment_does_not_wait()
    {
        var started = _kit.Time.GetUtcNow();
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        Assert.Equal(started, _kit.Time.GetUtcNow());
        Assert.Single(_kit.Incidents.Comments);
    }

    [Fact]
    public void The_actions_the_workflow_confirms_are_the_ones_that_can_be()
    {
        var confirmable = ActionNames.All.Where(n => _kit.Actions.TryGet(n, out var a) && a is Soar.Core.Actions.IConfirmableAction);
        Assert.Equal(ActionNames.Confirmed.Order(StringComparer.Ordinal), confirmable.Order(StringComparer.Ordinal));
    }

    private static bool IsUndecided(System.Text.Json.Nodes.JsonObject card) =>
        card.ToJsonString().Contains("obody decided on a", StringComparison.Ordinal);

    [Fact]
    public async Task Medium_severity_waits_four_hours()
    {
        var (_, ops) = await Run("identity-medium", PlaybookTypes.RespondUser, decision: null);
        Assert.Equal(TimeSpan.FromHours(4), ops.WaitedFor);
    }

    [Fact]
    public async Task Denied_approval_takes_no_disruptive_action()
    {
        var (outcomes, _) = await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(false, Kit.ApproverUpn));
        Assert.Equal(GuardCodes.Denied, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.Equal(2, _kit.Identity.Calls.Count);
    }

    [Fact]
    public async Task Approval_from_someone_outside_the_approver_group_is_refused()
    {
        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(true, Kit.OutsiderUpn));

        // Refused, card posted again; nobody valid answered, so it timed out.
        Assert.Equal(2, ops.ApprovalRequests.Count);
        Assert.Contains(ops.ApprovalRequests[1].Notes, n => n.Contains("not in the approver group", StringComparison.Ordinal));
        Assert.Equal(GuardCodes.TimedOut, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Deny_from_someone_outside_the_approver_group_does_not_cancel_containment()
    {
        var ops = new InProcessOperations(_kit, new ApprovalDecision(false, Kit.OutsiderUpn), Approved);
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        // The card is posted again and the real approver's answer counts.
        Assert.Equal(2, ops.ApprovalRequests.Count);
        Assert.Contains(ops.ApprovalRequests[1].Notes, n => n.Contains(Kit.OutsiderUpn, StringComparison.Ordinal));
        Assert.Equal(ActionStatus.Succeeded, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.Status);
    }

    [Fact]
    public async Task Repeated_answers_from_non_approvers_stop_after_three_cards()
    {
        var outsider = new ApprovalDecision(true, Kit.OutsiderUpn);
        var ops = new InProcessOperations(_kit, outsider, outsider, outsider, Approved);
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        Assert.Equal(IncidentWorkflow.MaxApprovalRounds, ops.ApprovalRequests.Count);
        Assert.Equal(GuardCodes.NotApprover, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.Single(_kit.Notifications.Posted, p => IsUndecided(p.Card));
    }

    [Fact]
    public async Task Timed_out_and_denied_steps_get_audit_rows()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, decision: null);
        var row = _kit.Audit.Records.Single(r => r.Action == ActionNames.DisableUser);
        Assert.Equal((GuardCodes.TimedOut, "Skipped", "skip:timed-out"), (row.ErrorCode, row.Result, row.Decision));
    }

    [Fact]
    public async Task A_failed_step_activity_still_runs_later_steps_and_writes_back()
    {
        var ops = new InProcessOperations(_kit, Approved) { FailStep = ActionNames.RevokeSessions };
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        Assert.Equal("activity-failed", outcomes.Single(o => o.Step.ActionName == ActionNames.RevokeSessions).Result.ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, outcomes.Single(o => o.Step.ActionName == ActionNames.DisableUser).Result.Status);
        Assert.Single(_kit.Incidents.Comments);
    }

    [Fact]
    public async Task A_failed_approval_request_still_writes_back()
    {
        var ops = new InProcessOperations(_kit, Approved) { FailApprovalRequest = true };
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        Assert.Equal("approval-request-failed", outcomes.Single(o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.Equal("fail:approval-request-failed", _kit.Audit.Records.Single(r => r.Action == ActionNames.DisableUser).Decision);
        Assert.Single(_kit.Incidents.Comments);
        Assert.Contains("soar-failed", Assert.Single(_kit.Incidents.Labels).Labels);
        Assert.Contains("couldn't be posted, so nobody was asked", System.Text.RegularExpressions.Regex.Unescape(
            Assert.Single(_kit.Notifications.Posted, p => IsUndecided(p.Card)).Card.ToJsonString()), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Approver_cannot_approve_action_on_their_own_account()
    {
        _kit.Directory.AddToGroup(Kit.ApproverGroupId, Kit.AliceId);

        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(true, Kit.AliceUpn));

        Assert.Contains(ops.ApprovalRequests[1].Notes, n => n.Contains("their own account", StringComparison.Ordinal));
        Assert.Equal(GuardCodes.TimedOut, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DryRun_runs_every_step_through_the_pipeline_without_api_calls_or_approval_cards()
    {
        _kit.Config.Mode = SoarMode.DryRun;

        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser);

        Assert.Equal(3, outcomes.Count);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.DryRun, o.Result.Status));
        Assert.Empty(ops.ApprovalRequests);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal(3, _kit.Audit.Records.Count);
        Assert.Equal(["soar-dryrun"], Assert.Single(_kit.Incidents.Labels).Labels);
    }

    [Fact]
    public async Task Off_runs_nothing_and_writes_nothing()
    {
        _kit.Config.Mode = SoarMode.Off;

        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUser);

        Assert.Empty(outcomes);
        Assert.Empty(ops.ApprovalRequests);
        Assert.Empty(_kit.Audit.Records);
        Assert.Empty(_kit.Incidents.Comments);
        Assert.Empty(_kit.Incidents.Labels);
    }

    [Fact]
    public async Task Switching_to_Off_while_waiting_for_approval_stops_the_approved_action()
    {
        var ops = new SwitchOffWhileWaiting(_kit);
        await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"), "i", ops);

        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
        Assert.Equal("Disabled", _kit.Audit.Records.Single(r => r.Action == ActionNames.DisableUser).Result);
    }

    private sealed class SwitchOffWhileWaiting(Kit kit) : IWorkflowOperations
    {
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request) => Task.CompletedTask;

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
        {
            kit.Config.Mode = SoarMode.Off;
            return Task.FromResult<ApprovalDecision?>(new(true, Kit.ApproverUpn));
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

    [Fact]
    public async Task ApprovalOnly_puts_every_step_on_one_card()
    {
        _kit.Config.Mode = SoarMode.ApprovalOnly;

        var (outcomes, ops) = await Run("device-malware", PlaybookTypes.RespondDevice, Approved);

        Assert.Equal(3, Assert.Single(ops.ApprovalRequests).Steps.Count);
        Assert.All(outcomes, o => Assert.Equal(Kit.ApproverUpn, o.ApprovedBy));
        Assert.Equal(3, _kit.Defender.Calls.Count);
    }

    [Fact]
    public async Task Break_glass_incident_is_skipped_as_protected_even_when_approved()
    {
        var (outcomes, _) = await Run("breakglass", PlaybookTypes.RespondUser, Approved);

        Assert.All(outcomes, o => Assert.Equal(GuardCodes.Protected, o.Result.ErrorCode));
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal(["soar-skipped:protected"], Assert.Single(_kit.Incidents.Labels).Labels);
    }

    [Fact]
    public async Task Malicious_phish_is_soft_deleted_without_an_approval_card()
    {
        var (outcomes, ops) = await Run("phish-malicious", PlaybookTypes.RespondEmail);

        Assert.Empty(ops.ApprovalRequests);
        Assert.Equal(ActionStatus.Succeeded, Assert.Single(outcomes).Result.Status);
        Assert.Equal(2, Assert.Single(_kit.Email.Calls).Recipients.Count);
        Assert.Contains("New-TenantAllowBlockListItems", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ioc_playbook_uses_threat_intel_to_decide()
    {
        _kit.ThreatIntel.Known.Add("66ff8abe7238aa19d0c718e03096f23efc6dce95");
        _kit.ThreatIntel.Known.Add("10.0.0.5");

        var (outcomes, ops) = await Run("ioc-mixed", PlaybookTypes.RespondIoc, Approved);

        // The hash is blocked automatically. The internal IP matched TI but is allowlisted, so nobody is asked about it.
        Assert.Equal(["indicator:FileSha1:66ff8abe7238aa19d0c718e03096f23efc6dce95"], _kit.Defender.Calls);
        Assert.Empty(ops.ApprovalRequests);
        Assert.Equal(GuardCodes.Allowlisted, Assert.Single(outcomes, o => o.Step.TargetId == "10.0.0.5").Result.ErrorCode);
    }

    [Fact]
    public async Task Comment_reports_threat_intel_matches_from_enrichment()
    {
        _kit.ThreatIntel.Known.Add("198.51.100.23");
        await Run("ioc-mixed", PlaybookTypes.RespondIoc);
        Assert.Contains("(1 with TI match)", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rerunning_the_same_incident_does_not_repeat_actions()
    {
        await Run("device-malware", PlaybookTypes.RespondDevice, Approved);
        var (second, _) = await Run("device-malware", PlaybookTypes.RespondDevice, Approved, "later");

        Assert.Equal(3, _kit.Defender.Calls.Count);
        Assert.All(second, o => Assert.Equal(ActionStatus.Duplicate, o.Result.Status));
    }

    [Fact]
    public async Task Notify_playbook_posts_a_card_and_comments_without_response_actions()
    {
        var (outcomes, _) = await Run("identity-high", PlaybookTypes.Notify);
        Assert.Equal(ActionNames.NotifyTeams, Assert.Single(outcomes).Step.ActionName);
        Assert.Single(_kit.Notifications.Posted);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Single(_kit.Incidents.Comments);
    }

    [Fact]
    public void Instance_id_is_stable_per_incident_and_playbook_and_has_no_slashes()
    {
        var a = IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId, PlaybookTypes.RespondUser);
        Assert.Equal(a, IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId.ToLowerInvariant(), PlaybookTypes.RespondUser));
        Assert.NotEqual(a, IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId, PlaybookTypes.RespondDevice));
        Assert.DoesNotContain('/', a);
        Assert.StartsWith("respond-user-", a, StringComparison.Ordinal);
    }
}

public class ApprovalValidatorTests
{
    private readonly Kit _kit = new();
    private static readonly PlannedStep[] UserStep = [new(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r")];

    [Fact]
    public async Task Approver_in_group_is_accepted() =>
        Assert.True((await _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), UserStep, default)).Valid);

    [Fact]
    public async Task Self_approval_by_upn_is_rejected()
    {
        _kit.Directory.AddToGroup(Kit.ApproverGroupId, Kit.AliceId);
        var steps = new[] { UserStep[0] with { TargetId = Kit.AliceUpn } };
        Assert.Equal(GuardCodes.SelfApproval, (await _kit.Approvals.ValidateAsync(new(true, Kit.AliceUpn), steps, default)).Code);
    }

    [Fact]
    public async Task Deny_from_an_approver_counts_but_from_anyone_else_does_not()
    {
        Assert.Equal(GuardCodes.Denied, (await _kit.Approvals.ValidateAsync(new(false, Kit.ApproverUpn), UserStep, default)).Code);
        Assert.Equal(GuardCodes.NotApprover, (await _kit.Approvals.ValidateAsync(new(false, Kit.OutsiderUpn), UserStep, default)).Code);
    }

    [Fact]
    public async Task Disabled_approver_is_rejected()
    {
        _kit.Directory.AddUser(Kit.ApproverId, Kit.ApproverUpn, enabled: false);
        Assert.Equal(GuardCodes.NotApprover, (await _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), UserStep, default)).Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-upn")]
    [InlineData("ghost@contoso.com")]
    public async Task Unknown_or_invalid_approver_is_rejected(string upn) =>
        Assert.Equal(GuardCodes.NotApprover, (await _kit.Approvals.ValidateAsync(new(true, upn), UserStep, default)).Code);

    [Fact]
    public async Task Missing_approver_group_config_fails_closed()
    {
        _kit.Config.Approvals.ApproverGroupId = "";
        Assert.Equal(GuardCodes.Misconfigured, (await _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), UserStep, default)).Code);
    }

    [Fact]
    public async Task Directory_error_fails_closed()
    {
        _kit.Directory.ThrowOnLookup = new HttpRequestException("Graph down");
        Assert.Equal(GuardCodes.GuardError, (await _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), UserStep, default)).Code);
    }
}
