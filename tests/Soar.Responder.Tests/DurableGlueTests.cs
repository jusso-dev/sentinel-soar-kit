using Microsoft.DurableTask;
using Microsoft.DurableTask.Client;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Responder.Activities;
using Soar.Responder.Intake;
using Soar.Responder.Orchestrations;
using Soar.Testing;

namespace Soar.Responder.Tests;

/// <summary>The thin Durable adapters: instance dedupe and restart, orchestrator wiring, and approval timeouts.</summary>
public class DurableGlueTests
{
    private static readonly WorkflowInput Input = new(Fixtures.Incident("identity-high"), "respond-user", "c1");

    private static DurableTaskClient Client(OrchestrationRuntimeStatus? existing)
    {
        var client = Substitute.For<DurableTaskClient>("test");
        client.GetInstanceAsync("inst", Arg.Any<CancellationToken>())
            .Returns(existing is { } s ? new OrchestrationMetadata(nameof(IncidentOrchestrator), "inst") { RuntimeStatus = s } : null);
        return client;
    }

    [Fact]
    public async Task New_instance_is_scheduled()
    {
        var client = Client(null);
        Assert.True(await new DurableOrchestrationGateway(client).StartIfNewAsync("inst", Input, default));
        await client.Received(1).ScheduleNewOrchestrationInstanceAsync(
            Arg.Any<TaskName>(), Input, Arg.Is<StartOrchestrationOptions>(o => o.InstanceId == "inst"), Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData(OrchestrationRuntimeStatus.Running, false)]
    [InlineData(OrchestrationRuntimeStatus.Pending, false)]
    [InlineData(OrchestrationRuntimeStatus.Completed, false)]
    [InlineData(OrchestrationRuntimeStatus.Failed, true)]
    [InlineData(OrchestrationRuntimeStatus.Terminated, true)]
    public async Task Only_failed_or_terminated_runs_start_again(OrchestrationRuntimeStatus status, bool starts)
    {
        var client = Client(status);
        Assert.Equal(starts, await new DurableOrchestrationGateway(client).StartIfNewAsync("inst", Input, default));
        await client.Received(starts ? 1 : 0).ScheduleNewOrchestrationInstanceAsync(
            Arg.Any<TaskName>(), Arg.Any<object?>(), Arg.Any<StartOrchestrationOptions?>(), Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData(OrchestrationRuntimeStatus.Completed, true)]
    [InlineData(OrchestrationRuntimeStatus.Running, false)]
    public async Task A_playbook_people_run_by_hand_can_start_again_once_finished(OrchestrationRuntimeStatus status, bool starts) =>
        Assert.Equal(starts, await new DurableOrchestrationGateway(Client(status)).StartIfNewAsync("inst", Input, default, again: true));

    [Fact]
    public async Task Losing_a_start_race_counts_as_already_started()
    {
        var client = Client(null);
        client.ScheduleNewOrchestrationInstanceAsync(Arg.Any<TaskName>(), Arg.Any<object?>(), Arg.Any<StartOrchestrationOptions?>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("exists"));
        Assert.False(await new DurableOrchestrationGateway(client).StartIfNewAsync("inst", Input, default));
    }

    [Theory]
    [InlineData(OrchestrationRuntimeStatus.Running, true)]
    [InlineData(OrchestrationRuntimeStatus.Pending, true)]
    [InlineData(OrchestrationRuntimeStatus.Completed, false)]
    public async Task Only_live_instances_take_approvals(OrchestrationRuntimeStatus status, bool running) =>
        Assert.Equal(running, await new DurableOrchestrationGateway(Client(status)).IsRunningAsync("inst", default));

    [Fact]
    public async Task Missing_instance_is_not_running_and_raise_approval_forwards_event()
    {
        var client = Client(null);
        var gateway = new DurableOrchestrationGateway(client);
        Assert.False(await gateway.IsRunningAsync("inst", default));

        var decision = new ApprovalDecision(true, Kit.ApproverUpn, "ok");
        await gateway.RaiseApprovalAsync("inst", decision, default);
        await client.Received(1).RaiseEventAsync("inst", IncidentOrchestrator.ApprovalEvent, decision, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Approval_timeout_becomes_null_and_decision_is_returned_on_answer()
    {
        var timeoutCtx = Substitute.For<TaskOrchestrationContext>();
        timeoutCtx.WaitForExternalEvent<ApprovalDecision>(IncidentOrchestrator.ApprovalEvent, Arg.Any<CancellationToken>())
            .ThrowsAsync(new TaskCanceledException());
        Assert.Null(await new DurableWorkflowOperations(timeoutCtx).WaitForApprovalAsync(TimeSpan.FromMinutes(30)));

        var answerCtx = Substitute.For<TaskOrchestrationContext>();
        var decision = new ApprovalDecision(true, Kit.ApproverUpn);
        answerCtx.CreateTimer(Arg.Any<DateTime>(), Arg.Any<CancellationToken>()).Returns(new TaskCompletionSource().Task);
        answerCtx.WaitForExternalEvent<ApprovalDecision>(IncidentOrchestrator.ApprovalEvent, Arg.Any<CancellationToken>())
            .Returns(decision);
        Assert.Equal(decision, await new DurableWorkflowOperations(answerCtx).WaitForApprovalAsync(TimeSpan.FromMinutes(30)));
    }

    [Theory]
    [InlineData(DateTimeKind.Utc)]
    [InlineData(DateTimeKind.Unspecified)]
    [InlineData(DateTimeKind.Local)]
    public void Workflow_time_comes_from_the_replay_safe_clock(DateTimeKind kind)
    {
        var context = Substitute.For<TaskOrchestrationContext>();
        var utc = new DateTime(2026, 11, 18, 2, 0, 0, DateTimeKind.Utc);
        var clock = kind switch
        {
            DateTimeKind.Local => utc.ToLocalTime(),
            DateTimeKind.Unspecified => DateTime.SpecifyKind(utc, DateTimeKind.Unspecified),
            _ => utc,
        };
        context.CurrentUtcDateTime.Returns(clock);
        Assert.Equal(new DateTimeOffset(utc, TimeSpan.Zero), new DurableWorkflowOperations(context).UtcNow);
    }

    [Fact]
    public async Task Durable_workflow_operations_delegate_every_activity_with_expected_retry_policy()
    {
        var context = Substitute.For<TaskOrchestrationContext>();
        var step = new PlannedStep(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "reason");
        var plan = new ResponsePlan(PlaybookTypes.RespondUser, [step], []);
        var planResult = new PlanResult(plan, SoarMode.Enforce, TimeSpan.FromMinutes(30));
        var actionResult = ActionResult.Succeeded("ok");
        var approvalCheck = ApprovalCheck.Ok();
        var approvalRequest = new ApprovalRequest("inst", Kit.IncidentArmId, "title", IncidentSeverity.High, [step], [], TimeSpan.FromMinutes(30), "c1");
        var validateInput = new ValidateApprovalInput(new ApprovalDecision(true, Kit.ApproverUpn), [step]);
        var runStepInput = new RunStepInput(Input, step, null);
        var writeBackInput = new WriteBackInput(Input, plan, SoarMode.Enforce, [new StepOutcome(step, actionResult)]);

        context.CallActivityAsync<PlanResult>(nameof(SoarActivities.PlanActivity), Input, Arg.Is<TaskOptions?>(o => o != null))
            .Returns(planResult);
        context.CallActivityAsync<ActionResult>(nameof(SoarActivities.RunStepActivity), runStepInput, null)
            .Returns(actionResult);
        context.CallActivityAsync<ApprovalCheck>(nameof(SoarActivities.ValidateApprovalActivity), validateInput, Arg.Is<TaskOptions?>(o => o != null))
            .Returns(approvalCheck);

        var ops = new DurableWorkflowOperations(context);
        Assert.Same(planResult, await ops.PlanAsync(Input));
        Assert.Same(actionResult, await ops.RunStepAsync(runStepInput));
        await ops.RequestApprovalAsync(approvalRequest);
        Assert.Same(approvalCheck, await ops.ValidateApprovalAsync(validateInput));
        await ops.AuditNotRunAsync(writeBackInput);
        await ops.WriteBackAsync(writeBackInput);
        var confirmInput = new ConfirmInput(Input, writeBackInput.Outcomes);
        IReadOnlyList<ActionResult?> confirmed = [null];
        context.CallActivityAsync<IReadOnlyList<ActionResult?>>(nameof(SoarActivities.ConfirmActivity), confirmInput, Arg.Is<TaskOptions?>(o => o != null))
            .Returns(confirmed);
        Assert.Same(confirmed, await ops.ConfirmAsync(confirmInput));
        await ops.WriteConfirmationAsync(writeBackInput);
        await ops.DelayAsync(TimeSpan.FromMinutes(4));
        await context.Received(1).CreateTimer(TimeSpan.FromMinutes(4), Arg.Any<CancellationToken>());
        await context.Received(1).CallActivityAsync(nameof(SoarActivities.WriteConfirmationActivity), writeBackInput, Arg.Is<TaskOptions?>(o => o != null));

        // RunStepActivity must NEVER have a Durable retry policy.
        await context.Received(1).CallActivityAsync<ActionResult>(nameof(SoarActivities.RunStepActivity), runStepInput, null);
        await context.Received(1).CallActivityAsync(nameof(SoarActivities.RequestApprovalActivity), approvalRequest, Arg.Is<TaskOptions?>(o => o != null));
        await context.Received(1).CallActivityAsync(nameof(SoarActivities.AuditNotRunActivity), writeBackInput, Arg.Is<TaskOptions?>(o => o != null));
        await context.Received(1).CallActivityAsync(nameof(SoarActivities.WriteBackActivity), writeBackInput, Arg.Is<TaskOptions?>(o => o != null));
    }

    [Fact]
    public async Task Incident_orchestrator_requires_input_and_executes_workflow()
    {
        var emptyCtx = Substitute.For<TaskOrchestrationContext>();
        emptyCtx.GetInput<WorkflowInput>().Returns((WorkflowInput?)null);
        await Assert.ThrowsAsync<InvalidOperationException>(() => IncidentOrchestrator.Run(emptyCtx));

        var step = new PlannedStep(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "reason");
        var plan = new ResponsePlan(PlaybookTypes.RespondUser, [step], []);
        var ctx = Substitute.For<TaskOrchestrationContext>();
        ctx.InstanceId.Returns("inst-1");
        ctx.GetInput<WorkflowInput>().Returns(Input);
        ctx.CallActivityAsync<PlanResult>(nameof(SoarActivities.PlanActivity), Input, Arg.Any<TaskOptions?>())
            .Returns(new PlanResult(plan, SoarMode.Enforce, TimeSpan.FromMinutes(30)));
        ctx.CallActivityAsync<ActionResult>(nameof(SoarActivities.RunStepActivity), Arg.Any<RunStepInput>(), Arg.Any<TaskOptions?>())
            .Returns(ActionResult.Succeeded("revoked"));

        var outcomes = await IncidentOrchestrator.Run(ctx);
        var outcome = Assert.Single(outcomes);
        Assert.Equal(ActionStatus.Succeeded, outcome.Result.Status);
        await ctx.Received(1).CallActivityAsync(nameof(SoarActivities.WriteBackActivity), Arg.Any<WriteBackInput>(), Arg.Any<TaskOptions?>());
    }
}
