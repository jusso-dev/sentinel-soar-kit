using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Actions;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Reporting;

namespace Soar.Core.Workflow;

/// <summary>
/// The non-deterministic work behind each workflow operation. Durable activities in the Function app are
/// one-line wrappers around these methods.
/// </summary>
public sealed class WorkflowServices(
    DecisionEngine decisions,
    IActionCatalog actions,
    EnrichmentService enrichment,
    IIncidentWriter incidents,
    IApprovalRequester approvals,
    IOptionsMonitor<SoarOptions> options,
    ILogger<WorkflowServices> logger)
{
    /// <summary>Enriches (threat intel, users, devices, sign-ins, related incidents, playbook data), then plans.</summary>
    public async Task<PlanResult> PlanAsync(WorkflowInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var incident = await enrichment.EnrichAsync(input.Incident, input.Playbook, ct).ConfigureAwait(false);
        var config = options.CurrentValue;
        return new PlanResult(decisions.Plan(incident, input.Playbook), config.Mode, config.Approvals.TimeoutFor(incident.Severity), incident);
    }

    public Task<ActionResult> RunStepAsync(RunStepInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!actions.TryGet(input.Step.ActionName, out var action))
        {
            return Task.FromResult(ActionResult.Failed($"Unknown action {input.Step.ActionName}.", "unknown-action"));
        }

        var request = new ActionRequest(
            input.Workflow.Incident.IncidentArmId,
            input.Step.TargetId,
            input.Step.Reason,
            input.ApprovedBy,
            input.Workflow.CorrelationId,
            input.Workflow.Playbook,
            input.Step.Parameters,
            input.Workflow.Incident);
        return action.ExecuteAsync(request, ct);
    }

    /// <summary>Builds the approval card and hands it to the approval workflow (DESIGN.md 5.5).</summary>
    public Task RequestApprovalAsync(ApprovalRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        return approvals.RequestAsync(request, SoarCards.Approval(request), ct);
    }

    public async Task WriteBackAsync(WriteBackInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var armId = input.Workflow.Incident.IncidentArmId;
        var comment = IncidentCommentBuilder.Build(input.Workflow.Incident, input.Plan, input.Mode, input.Outcomes, input.Workflow.CorrelationId);
        await incidents.AddCommentAsync(armId, comment, ct).ConfigureAwait(false);

        var tags = IncidentCommentBuilder.Tags(input.Mode, input.Outcomes).Concat(input.Plan.Labels).Distinct(StringComparer.Ordinal).ToList();
        if (tags.Count > 0)
        {
            try
            {
                await incidents.AddLabelsAsync(armId, tags, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The comment already carries the outcome; a lost label isn't worth failing the run over.
                logger.LogWarning(ex, "Adding labels failed for {Incident}", armId);
            }
        }
    }
}
