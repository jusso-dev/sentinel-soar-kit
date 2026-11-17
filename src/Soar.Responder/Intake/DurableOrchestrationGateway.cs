using Microsoft.DurableTask.Client;
using Soar.Core.Approvals;
using Soar.Core.Workflow;
using Soar.Responder.Orchestrations;

namespace Soar.Responder.Intake;

public sealed class DurableOrchestrationGateway(DurableTaskClient client) : IOrchestrationGateway
{
    public async Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct)
    {
        var existing = await client.GetInstanceAsync(instanceId, ct).ConfigureAwait(false);
        if (existing is not null)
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

    public async Task<bool> IsRunningAsync(string instanceId, CancellationToken ct)
    {
        var instance = await client.GetInstanceAsync(instanceId, ct).ConfigureAwait(false);
        return instance is { RuntimeStatus: OrchestrationRuntimeStatus.Running or OrchestrationRuntimeStatus.Pending };
    }

    public Task RaiseApprovalAsync(string instanceId, ApprovalDecision decision, CancellationToken ct) =>
        client.RaiseEventAsync(instanceId, IncidentOrchestrator.ApprovalEvent, decision, ct);
}
