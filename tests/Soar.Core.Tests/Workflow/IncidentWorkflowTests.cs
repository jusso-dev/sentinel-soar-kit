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

    private sealed class InProcessOperations(Kit kit, ApprovalDecision? decision) : IWorkflowOperations
    {
        public List<ApprovalRequest> ApprovalRequests { get; } = [];
        public TimeSpan? WaitedFor { get; private set; }

        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);

        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            ApprovalRequests.Add(request);
            return Task.CompletedTask;
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
        {
            WaitedFor = timeout;
            return Task.FromResult(decision);
        }

        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) =>
            kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);

        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
    }

    private async Task<(IReadOnlyList<StepOutcome> Outcomes, InProcessOperations Ops)> Run(
        string fixture, string playbook, ApprovalDecision? decision = null)
    {
        var ops = new InProcessOperations(_kit, decision);
        var input = new WorkflowInput(Fixtures.Incident(fixture), playbook, "corr-wf");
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
        var (outcomes, _) = await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(true, Kit.OutsiderUpn));
        Assert.Equal(GuardCodes.NotApprover, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
        Assert.DoesNotContain(_kit.Identity.Calls, c => c.StartsWith("enabled=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Approver_cannot_approve_action_on_their_own_account()
    {
        _kit.Directory.AddToGroup(Kit.ApproverGroupId, Kit.AliceId);

        var (outcomes, _) = await Run("identity-high", PlaybookTypes.RespondUser, new ApprovalDecision(true, Kit.AliceUpn));

        Assert.Equal(GuardCodes.SelfApproval, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.ErrorCode);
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
        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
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
        _kit.ThreatIntel.Known.Add("da39a3ee5e6b4b0d3255bfef95601890afd80709");
        _kit.ThreatIntel.Known.Add("10.0.0.5");

        var (outcomes, ops) = await Run("ioc-mixed", PlaybookTypes.RespondIoc, Approved);

        // The hash is blocked automatically. The internal IP matched TI but is allowlisted, so it's refused after approval.
        Assert.Equal(["indicator:FileSha1:da39a3ee5e6b4b0d3255bfef95601890afd80709"], _kit.Defender.Calls);
        Assert.Equal("10.0.0.5", Assert.Single(Assert.Single(ops.ApprovalRequests).Steps).TargetId);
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
        var (second, _) = await Run("device-malware", PlaybookTypes.RespondDevice, Approved);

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
