using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Actions;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.State;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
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
    IAuditSink audit,
    TimeProvider time,
    BuildInfo build,
    JsonPlaybookService playbooks,
    UndoPlanner undo,
    ILogger<WorkflowServices> logger)
{
    /// <summary>
    /// Enriches (threat intel, users, devices, sign-ins, related incidents, playbook data), then plans: with the
    /// decision engine for the C# playbooks, or from the client's JSON for any other name.
    /// </summary>
    public async Task<PlanResult> PlanAsync(WorkflowInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Playbook == PlaybookTypes.RespondUndo)
        {
            var settings = options.CurrentValue;
            return new PlanResult(await undo.PlanAsync(input.Incident, ct).ConfigureAwait(false), settings.Mode, settings.Approvals.TimeoutFor(input.Incident.Severity), input.Incident);
        }

        if (!PlaybookTypes.IsKnown(input.Playbook))
        {
            return await playbooks.PlanAsync(input, ct).ConfigureAwait(false);
        }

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

        if (input.Step.Undo is { } record)
        {
            // Undo is always approval-gated. The workflow asked; check again here, as the action pipeline does.
            return options.CurrentValue.Mode > SoarMode.DryRun && string.IsNullOrWhiteSpace(input.ApprovedBy)
                ? Task.FromResult(ActionResult.Skipped($"Undoing {input.Step.ActionName} needs an approval.", GuardCodes.ApprovalRequired))
                : action.RollbackAsync(record, ct, input.ApprovedBy);
        }

        var request = new ActionRequest(
            input.Workflow.Incident.IncidentArmId,
            input.Step.TargetId,
            input.Step.Reason,
            input.ApprovedBy,
            input.Workflow.CorrelationId,
            input.Workflow.Playbook,
            input.Step.Parameters,
            input.Workflow.Incident,
            input.Step.ModeCap);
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
        await AuditNotRunAsync(input, ct).ConfigureAwait(false);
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

    /// <summary>
    /// One audit row per step the approval stopped (timed out, denied, refused), so SoarAudit_CL and the weekly
    /// report see them. Steps that ran wrote their own row.
    /// </summary>
    private async Task AuditNotRunAsync(WriteBackInput input, CancellationToken ct)
    {
        foreach (var o in input.Outcomes.Where(o => o.NotRun))
        {
            var record = new AuditRecord(
                TimeGenerated: time.GetUtcNow(),
                IncidentId: input.Workflow.Incident.IncidentArmId,
                Playbook: input.Workflow.Playbook,
                Action: o.Step.Undo is null ? o.Step.ActionName : $"{o.Step.ActionName}:rollback",
                Target: o.Step.TargetId,
                Mode: input.Mode.ToString(),
                Decision: $"skip:{o.Result.ErrorCode}",
                ApprovedBy: o.ApprovedBy,
                Result: o.Result.Status.ToString(),
                ErrorCode: o.Result.ErrorCode,
                CorrelationId: input.Workflow.CorrelationId,
                IdempotencyKey: IdempotencyKey.Compute(input.Workflow.Incident.IncidentArmId, o.Step.ActionName, o.Step.TargetId),
                DurationMs: 0,
                GitSha: build.GitSha);
            try
            {
                await audit.WriteAsync(record, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Audit write failed for {Action} on {Target} ({CorrelationId})", o.Step.ActionName, o.Step.TargetId, input.Workflow.CorrelationId);
            }
        }
    }
}
