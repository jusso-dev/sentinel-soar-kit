using Microsoft.DurableTask.Client;
using Soar.Core.Approvals;
using Soar.Core.Workflow;
using Soar.Responder.Orchestrations;

namespace Soar.Responder.Intake;

public sealed class DurableOrchestrationGateway(DurableTaskClient client) : IOrchestrationGateway
{
    public async Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false)
    {
        var existing = await client.GetInstanceAsync(instanceId, ct).ConfigureAwait(false);
        if (existing is not null && !CanRestart(existing.RuntimeStatus) && !(again && existing.RuntimeStatus == OrchestrationRuntimeStatus.Completed))
        {
            return false;
        }

        try
        {
            await client.ScheduleNewOrchestrationInstanceAsync(
                nameof(IncidentOrchestrator), input, new Microsoft.DurableTask.StartOrchestrationOptions(instanceId), ct).ConfigureAwait(false);
            return true;
        }
        catch (InvalidOperationException)
        {
            // Lost a race with a parallel trigger for the same incident and playbook.
            return false;
        }
    }

    /// <summary>
    /// A failed or terminated run can be started again (same instance ID) by a re-trigger, so one transient
    /// failure doesn't block the incident for good. Idempotency keys stop finished actions running twice.
    /// Completed runs stay done: re-running them would only repeat the comment. The undo playbook is the exception,
    /// because an analyst starts it by hand and may need it again.
    /// </summary>
    internal static bool CanRestart(OrchestrationRuntimeStatus status) =>
        status is OrchestrationRuntimeStatus.Failed or OrchestrationRuntimeStatus.Terminated;

    public async Task<bool> IsRunningAsync(string instanceId, CancellationToken ct)
    {
        var instance = await client.GetInstanceAsync(instanceId, ct).ConfigureAwait(false);
        return instance is { RuntimeStatus: OrchestrationRuntimeStatus.Running or OrchestrationRuntimeStatus.Pending };
    }

    public Task RaiseApprovalAsync(string instanceId, ApprovalDecision decision, CancellationToken ct) =>
        client.RaiseEventAsync(instanceId, IncidentOrchestrator.ApprovalEvent, decision, ct);
}
