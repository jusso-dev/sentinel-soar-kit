using Microsoft.DurableTask;
using Microsoft.DurableTask.Client;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Soar.Core.Approvals;
using Soar.Core.Workflow;
using Soar.Responder.Intake;
using Soar.Responder.Orchestrations;
using Soar.Testing;

namespace Soar.Responder.Tests;

/// <summary>The thin Durable adapters: instance dedupe and restart, and approval timeouts.</summary>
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
    public async Task Approval_timeout_becomes_null()
    {
        var context = Substitute.For<TaskOrchestrationContext>();
        context.WaitForExternalEvent<ApprovalDecision>(IncidentOrchestrator.ApprovalEvent, Arg.Any<TimeSpan>())
            .ThrowsAsync(new TaskCanceledException());
        Assert.Null(await new DurableWorkflowOperations(context).WaitForApprovalAsync(TimeSpan.FromMinutes(30)));
    }

    [Fact]
    public void Workflow_time_comes_from_the_replay_safe_clock()
    {
        var context = Substitute.For<TaskOrchestrationContext>();
        context.CurrentUtcDateTime.Returns(new DateTime(2026, 11, 18, 2, 0, 0, DateTimeKind.Utc));
        Assert.Equal(new DateTimeOffset(2026, 11, 18, 2, 0, 0, TimeSpan.Zero), new DurableWorkflowOperations(context).UtcNow);
    }
}
