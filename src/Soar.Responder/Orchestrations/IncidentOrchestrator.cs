using Microsoft.Azure.Functions.Worker;
using Microsoft.DurableTask;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Responder.Activities;

namespace Soar.Responder.Orchestrations;

/// <summary>Durable orchestration for one incident and playbook. All logic lives in <see cref="IncidentWorkflow"/>.</summary>
public static class IncidentOrchestrator
{
    public const string ApprovalEvent = "ApprovalDecision";

    [Function(nameof(IncidentOrchestrator))]
    public static async Task<IReadOnlyList<StepOutcome>> Run([OrchestrationTrigger] TaskOrchestrationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var input = context.GetInput<WorkflowInput>() ?? throw new InvalidOperationException("Orchestration started without input.");
        return await IncidentWorkflow.RunAsync(input, context.InstanceId, new DurableWorkflowOperations(context)).ConfigureAwait(true);
    }
}

/// <summary>Maps workflow operations onto Durable activities and external events.</summary>
internal sealed class DurableWorkflowOperations(TaskOrchestrationContext context) : IWorkflowOperations
{
    private static readonly TaskOptions Retry = TaskOptions.FromRetryPolicy(new RetryPolicy(3, TimeSpan.FromSeconds(5), 2));

    public Task<PlanResult> PlanAsync(WorkflowInput input) =>
        context.CallActivityAsync<PlanResult>(nameof(SoarActivities.PlanActivity), input, Retry);

    // Actions are not retried by Durable: idempotency and the HTTP retry policy already cover safe retries.
    public Task<ActionResult> RunStepAsync(RunStepInput input) =>
        context.CallActivityAsync<ActionResult>(nameof(SoarActivities.RunStepActivity), input);

    public Task RequestApprovalAsync(ApprovalRequest request) =>
        context.CallActivityAsync(nameof(SoarActivities.RequestApprovalActivity), request, Retry);

    public async Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
    {
        try
        {
            return await context.WaitForExternalEvent<ApprovalDecision>(IncidentOrchestrator.ApprovalEvent, timeout).ConfigureAwait(true);
        }
        catch (TaskCanceledException)
        {
            return null;
        }
    }

    public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) =>
        context.CallActivityAsync<ApprovalCheck>(nameof(SoarActivities.ValidateApprovalActivity), input, Retry);

    public Task AuditNotRunAsync(WriteBackInput input) =>
        context.CallActivityAsync(nameof(SoarActivities.AuditNotRunActivity), input, Retry);

    public Task WriteBackAsync(WriteBackInput input) =>
        context.CallActivityAsync(nameof(SoarActivities.WriteBackActivity), input, Retry);

    public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) =>
        context.CallActivityAsync<IReadOnlyList<ActionResult?>>(nameof(SoarActivities.ConfirmActivity), input, Retry);

    public Task WriteConfirmationAsync(WriteBackInput input) =>
        context.CallActivityAsync(nameof(SoarActivities.WriteConfirmationActivity), input, Retry);

    public Task DelayAsync(TimeSpan delay) => context.CreateTimer(delay, CancellationToken.None);

    public DateTimeOffset UtcNow => context.CurrentUtcDateTime.Kind == DateTimeKind.Local
        ? new DateTimeOffset(context.CurrentUtcDateTime).ToUniversalTime()
        : new DateTimeOffset(context.CurrentUtcDateTime, TimeSpan.Zero);
}
