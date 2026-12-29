using System.Globalization;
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
using Soar.Core.Guards;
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
    AlertEntityScope alertEntities,
    PilotScope pilot,
    IIdempotencyStore idempotency,
    IAlertLedger ledger,
    ILogger<WorkflowServices> logger)
{
    /// <summary>
    /// Narrows the incident to the alerts this run is about, enriches it (threat intel, users, devices, sign-ins,
    /// related incidents, playbook data), then plans: with the decision engine for the C# playbooks, or from the
    /// client's JSON for any other name.
    /// </summary>
    public async Task<PlanResult> PlanAsync(WorkflowInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Playbook == PlaybookTypes.RespondUndo)
        {
            var settings = options.CurrentValue;
            var (undoPlan, enrichedIncident) = await undo.PlanForWorkflowAsync(input.Incident, ct).ConfigureAwait(false);
            return new PlanResult(undoPlan, settings.Mode, settings.Approvals.TimeoutFor(input.Incident.Severity), enrichedIncident);
        }

        var whole = input.Incident;
        if (input.Playbook != PlaybookTypes.Notify)
        {
            // Notify is about the incident, whichever alerts it has.
            input = input with { Incident = await alertEntities.NarrowAsync(input.Incident, input.AlertIds, input.Unsure, ct).ConfigureAwait(false) };
        }

        var result = PlaybookTypes.IsKnown(input.Playbook) ? await PlanBuiltInAsync(input, ct).ConfigureAwait(false) : await playbooks.PlanAsync(input, ct).ConfigureAwait(false);
        var plan = PlanRules.ForFocus(result.Plan, input.Incident.Focus, input.FollowUp, whole, options.CurrentValue.FanOut);
        plan = await pilot.ApplyAsync(plan, ct).ConfigureAwait(false);
        return result with { Plan = await WithoutRepeatsAsync(input, plan, result, ct).ConfigureAwait(false) };
    }

    private async Task<PlanResult> PlanBuiltInAsync(WorkflowInput input, CancellationToken ct)
    {
        var incident = await enrichment.EnrichAsync(input.Incident, input.Playbook, ct).ConfigureAwait(false);
        var config = options.CurrentValue;
        return new PlanResult(decisions.Plan(incident, input.Playbook), config.Mode, config.Approvals.TimeoutFor(incident.Severity), incident);
    }

    /// <summary>
    /// Takes out steps already done on this incident, or already on an approval card that's still open. An incident can
    /// gain an alert every few minutes, and a new card each time for the same account teaches people to approve without
    /// reading. In a first run only steps that would ask are checked: an automatic one reports "already done" itself.
    ///
    /// Asking is claimed here and not when the card is posted. Two playbooks can plan the same step at the same moment, and
    /// with two cards, denying one wouldn't stop the other.
    /// </summary>
    private async Task<ResponsePlan> WithoutRepeatsAsync(WorkflowInput input, ResponsePlan plan, PlanResult result, CancellationToken ct)
    {
        var (kept, notes) = (new List<PlannedStep>(), plan.Notes.ToList());
        var refusals = new Dictionary<string, GuardResult>(StringComparer.OrdinalIgnoreCase);
        foreach (var step in plan.Steps)
        {
            var mode = ModePolicy.Cap(result.Mode, step.ModeCap);
            var asks = ModePolicy.Resolve(mode, step.Mode) == StepExecution.AwaitApproval;
            if ((asks || (input.FollowUp && (mode > SoarMode.DryRun || step.Mode == ActionMode.Notify))) && await RepeatAsync(input, step, asks ? result.ApprovalTimeout : null, ct).ConfigureAwait(false) is { } why)
            {
                notes.Add($"{step.ActionName} on {step.TargetId}: {why}");
                continue;
            }

            kept.Add(asks && await RefusalAsync(input, step, refusals, ct).ConfigureAwait(false) is { } refused ? step with { Refused = refused } : step);
        }

        // Nothing new to say about an incident that already has this playbook's comment.
        return plan with { Steps = kept, Notes = notes, Quiet = plan.Quiet || (input.FollowUp && kept.Count == 0) };
    }

    /// <summary>Targets checked before asking. Past this a plan is asked about as it is, and refused where it has to be then.</summary>
    private const int MaxRefusalChecks = 50;

    /// <summary>
    /// Why the action would be refused even with an approval, or null. Asking somebody to approve disabling a protected account,
    /// and then not doing it, wastes the answer and hides that a person has to act. A check that fails isn't a refusal: the
    /// action checks again before it runs.
    /// </summary>
    private async Task<GuardResult?> RefusalAsync(WorkflowInput input, PlannedStep step, Dictionary<string, GuardResult> known, CancellationToken ct)
    {
        if (step.Undo is not null || !actions.TryGet(step.ActionName, out var action))
        {
            return null;
        }

        // The file as well: one device can have an ordinary file to quarantine and one that's refused.
        var target = $"{step.TargetKind}|{step.TargetId}|{step.Parameters?.GetValueOrDefault(Actions.Devices.QuarantineFileAction.Sha1Parameter)}";
        if (!known.TryGetValue(target, out var guard))
        {
            if (known.Count >= MaxRefusalChecks)
            {
                return null;
            }

            try
            {
                guard = await action.CheckGuardsAsync(Request(input.Incident.IncidentArmId, input.Incident, input.Playbook, input.CorrelationId, step, null), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Couldn't check {Action} on {Target} before asking", step.ActionName, step.TargetId);
                return null;
            }

            // The rest can be about this step's parameters, such as one file of several on a device.
            if (guard.Allowed || guard.Code is GuardCodes.Protected or GuardCodes.NotFound)
            {
                known[target] = guard;
            }
        }

        return guard.Allowed || guard.Code == GuardCodes.GuardError ? null : guard;
    }

    /// <param name="askFor">How long approvers would have. Null when the step doesn't ask.</param>
    private async Task<string?> RepeatAsync(WorkflowInput input, PlannedStep step, TimeSpan? askFor, CancellationToken ct)
    {
        if (!actions.TryGet(step.ActionName, out var action))
        {
            return null;
        }

        try
        {
            var request = Request(input.Incident.IncidentArmId, input.Incident, input.Playbook, input.CorrelationId, step, null);
            var key = action.KeyFor(request);
            var now = time.GetUtcNow();
            if (await idempotency.GetAsync(key, ct).ConfigureAwait(false) is { } done && action.StillDone(done, now)
                && !await DidNotHappenAsync(action, request, done, ct).ConfigureAwait(false))
            {
                return "already done on this incident.";
            }

            return askFor is { } period
                && await ledger.TryAskAsync(key, new Lease(input.InstanceId ?? input.CorrelationId, now + period), now, ct).ConfigureAwait(false) is { } asked
                ? $"approvers were already asked, or it was refused, so not asked again until {asked.Until.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC."
                : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Asking twice is better than not at all, and the action checks again before it runs.
            logger.LogWarning(ex, "Couldn't check whether {Action} on {Target} was already done or asked", step.ActionName, step.TargetId);
            return null;
        }
    }

    /// <summary>
    /// A device can be off when it's isolated, come back hours later, and fail then. Nobody is watching by that time, so look
    /// again before calling it done. Finding out clears the record, so the action can run.
    /// </summary>
    private async Task<bool> DidNotHappenAsync(IResponseAction action, ActionRequest request, DoneAction done, CancellationToken ct)
    {
        if (action is not IConfirmableAction confirmable || string.IsNullOrWhiteSpace(done.Result.ExternalId))
        {
            return false;
        }

        try
        {
            return await confirmable.ConfirmAsync(request, done.Result, ct).ConfigureAwait(false) is { Status: ActionStatus.Failed };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Couldn't look again at {Action} on {Target}", action.Name, request.TargetId);
            return false;
        }
    }

    private string KeyOf(WorkflowInput run, PlannedStep step) =>
        step.Undo is null && actions.TryGet(step.ActionName, out var action)
            ? action.KeyFor(Request(run.Incident.IncidentArmId, run.Incident, run.Playbook, run.CorrelationId, step, null))
            : IdempotencyKey.Compute(run.Incident.IncidentArmId, step.ActionName, step.TargetId);

    private static ActionRequest Request(string incidentArmId, IncidentContext? incident, string playbook, string correlationId, PlannedStep step, string? approvedBy) =>
        new(incidentArmId, step.TargetId, step.Reason, approvedBy, correlationId, playbook, step.Parameters, incident, step.ModeCap);

    public async Task<ActionResult> RunStepAsync(RunStepInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!actions.TryGet(input.Step.ActionName, out var action))
        {
            return ActionResult.Failed($"Unknown action {input.Step.ActionName}.", "unknown-action");
        }

        if (input.Step.Undo is { } record)
        {
            // Undo is always approval-gated. The workflow asked; check again here, as the action pipeline does.
            if (options.CurrentValue.Mode > SoarMode.DryRun && string.IsNullOrWhiteSpace(input.ApprovedBy))
            {
                return ActionResult.Skipped($"Undoing {input.Step.ActionName} needs an approval.", GuardCodes.ApprovalRequired);
            }

            if (options.CurrentValue.Mode > SoarMode.DryRun
                && await undo.ReliedOnSinceAsync(input.Step, input.Workflow.Incident, ct).ConfigureAwait(false) is { } relied)
            {
                await AuditAsync(input.Workflow, options.CurrentValue.Mode, new(input.Step, relied, input.ApprovedBy), ct).ConfigureAwait(false);
                return relied;
            }

            return await action.RollbackAsync(record, ct, input.ApprovedBy).ConfigureAwait(false);
        }

        var run = input.Workflow;
        var request = Request(run.Incident.IncidentArmId, run.Incident, run.Playbook, run.CorrelationId, input.Step, input.ApprovedBy);
        var refused = await StoppedMeanwhileAsync(run, action, request, ct).ConfigureAwait(false)
            ?? await ClosedMeanwhileAsync(input, action, request, ct).ConfigureAwait(false);
        if (refused is not null)
        {
            await AuditAsync(run, ModePolicy.Cap(options.CurrentValue.Mode, input.Step.ModeCap), new(input.Step, refused, input.ApprovedBy), ct).ConfigureAwait(false);
            // The approval wasn't used. If an alert reopens the incident, or another playbook wants the same, it may ask again.
            await ForgetAskedAsync(run, input.Step, ct).ConfigureAwait(false);
            return refused;
        }

        return await action.ExecuteAsync(request, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Off is how a playbook that does harm is stopped, and an open card mustn't get round it. The same for one that was lowered
    /// to DryRun: the approver has to hear that nothing happened. The client's own mode is read by the action itself.
    /// </summary>
    private async Task<ActionResult?> StoppedMeanwhileAsync(WorkflowInput run, IResponseAction action, ActionRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.ApprovedBy) || options.CurrentValue.Mode <= SoarMode.DryRun)
        {
            return null;
        }

        var now = PlaybookTypes.IsKnown(run.Playbook)
            ? QuickWins.ForPlaybook(run.Playbook) is { } quickWin && !options.CurrentValue.IsQuickWinEnabled(quickWin) ? SoarMode.Off : null
            : await playbooks.ModeNowAsync(run.Playbook, ct).ConfigureAwait(false);
        if (now is not (SoarMode.Off or SoarMode.DryRun))
        {
            return null;
        }

        try
        {
            if (await action.HasBegunAsync(request, ct).ConfigureAwait(false))
            {
                return null;
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Couldn't check whether {Action} on {Target} had begun", action.Name, request.TargetId);
        }

        return ActionResult.Skipped($"Not done: the playbook had been {(now == SoarMode.Off ? "switched off" : "set to DryRun")} by then.", GuardCodes.PlaybookOff);
    }

    /// <summary>How long an approved action waits to hear whether its incident is still open.</summary>
    private static readonly TimeSpan StateTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// An approval can come hours after the card, and by then an analyst may have closed the incident as a false positive. The
    /// approver can't see that on the card. Whenever there's doubt the approved action goes ahead: containment that was wrong
    /// can be undone.
    /// </summary>
    private async Task<ActionResult?> ClosedMeanwhileAsync(RunStepInput input, IResponseAction action, ActionRequest request, CancellationToken ct)
    {
        var (step, incident) = (input.Step, input.Workflow.Incident);
        if (string.IsNullOrWhiteSpace(input.ApprovedBy) || options.CurrentValue.Mode <= SoarMode.DryRun
            || ActionNames.NotAResponse.Contains(step.ActionName) || step.ActionName == ActionNames.CloseIncident
            // Somebody ran the playbook on an incident that was closed already, so they meant to.
            || incident.Status is null || IsClosed(incident.Status))
        {
            return null;
        }

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(StateTimeout);
            var now = await incidents.GetStateAsync(incident.IncidentArmId, limit.Token).ConfigureAwait(false);
            var benign = IsClosed(now.Status)
                && (string.Equals(now.Classification, nameof(IncidentClassification.FalsePositive), StringComparison.OrdinalIgnoreCase)
                    || string.Equals(now.Classification, nameof(IncidentClassification.BenignPositive), StringComparison.OrdinalIgnoreCase))
                // Defender merged it into another incident, where the threat goes on.
                && !now.Labels.Contains(IncidentLabels.MergedAway, StringComparer.OrdinalIgnoreCase)
                // This kit closed it, and not a person who looked.
                && now.ClassificationComment?.StartsWith(IIncidentWriter.ClosedByKit, StringComparison.Ordinal) != true;

            return !benign || await action.HasBegunAsync(request, ct).ConfigureAwait(false)
                ? null
                : ActionResult.Skipped($"Not done: the incident had been closed as {now.Classification} by then.", GuardCodes.IncidentClosed);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Couldn't check whether {Incident} was closed, so {Action} goes ahead as approved", incident.IncidentArmId, step.ActionName);
            return null;
        }
    }

    private static bool IsClosed(string? status) => string.Equals(status, "Closed", StringComparison.OrdinalIgnoreCase);

    /// <summary>Builds the approval card and hands it to the approval workflow (DESIGN.md 5.5).</summary>
    public async Task RequestApprovalAsync(ApprovalRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            await approvals.RequestAsync(request, SoarCards.Approval(request), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Nobody was asked, so another playbook may. If this is retried, posting it takes the steps back.
            await ForEachAskedAsync(request, key => ledger.ClearAskedAsync(key, request.InstanceId, ct)).ConfigureAwait(false);
            throw;
        }

        // The card is posted. Failing here would post it again.
        var asked = new Lease(request.InstanceId, time.GetUtcNow() + request.Timeout);
        await ForEachAskedAsync(request, key => ledger.SetAskedAsync(key, asked, ct)).ConfigureAwait(false);
    }

    private async Task ForEachAskedAsync(ApprovalRequest request, Func<string, Task> record)
    {
        foreach (var step in request.Steps.Where(s => s.Undo is null))
        {
            try
            {
                if (actions.TryGet(step.ActionName, out var action))
                {
                    await record(action.KeyFor(Request(request.IncidentArmId, request.Incident, request.Playbook, request.CorrelationId, step, null))).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Couldn't record whether approvers were asked about {Action} on {Target}", step.ActionName, step.TargetId);
            }
        }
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
            await AddLabelsAsync(armId, tags, ct).ConfigureAwait(false);
        }
    }

    /// <summary>What became of each action Defender had only accepted. Null where that isn't known yet, or couldn't be read.</summary>
    public async Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var run = input.Workflow;
        var results = new List<ActionResult?>();
        foreach (var o in input.Submitted)
        {
            ActionResult? result = null;
            try
            {
                if (actions.TryGet(o.Step.ActionName, out var action) && action is IConfirmableAction confirmable)
                {
                    if (o.Step.Undo is { } record)
                    {
                        result = await confirmable.ConfirmRollbackAsync(record, o.Result, o.ApprovedBy, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        var request = Request(run.Incident.IncidentArmId, run.Incident, run.Playbook, run.CorrelationId, o.Step, o.ApprovedBy);
                        result = await confirmable.ConfirmAsync(request, o.Result, ct).ConfigureAwait(false);
                        // Approvers have answered, and from here the record of it being done stops anyone asking again. If it turns
                        // out not to have happened, now or hours from now, their answer mustn't.
                        await ledger.ClearAskedAsync(action.KeyFor(request), run.InstanceId ?? run.CorrelationId, ct).ConfigureAwait(false);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Couldn't finish finding out what became of {Action} on {Target}", o.Step.ActionName, o.Step.TargetId);
            }

            results.Add(result);
        }

        return results;
    }

    /// <summary>A second, short comment: whether the containment the first one called submitted took effect.</summary>
    public async Task WriteConfirmationAsync(WriteBackInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var armId = input.Workflow.Incident.IncidentArmId;
        await incidents.AddCommentAsync(armId, IncidentCommentBuilder.Confirmation(input.Workflow.Incident, input.Workflow.Playbook, input.Outcomes, input.Workflow.CorrelationId), ct).ConfigureAwait(false);
        if (input.Outcomes.Any(o => o.Result.Status == ActionStatus.Failed))
        {
            await AddLabelsAsync(armId, ["soar-failed"], ct).ConfigureAwait(false);
        }
    }

    private async Task AddLabelsAsync(string armId, IReadOnlyCollection<string> tags, CancellationToken ct)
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

    /// <summary>
    /// One audit row per step the approval stopped (timed out, denied, refused), so SoarAudit_CL and the weekly
    /// report see them. Steps that ran wrote their own row.
    /// </summary>
    public async Task AuditNotRunAsync(WriteBackInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        foreach (var o in input.Outcomes.Where(o => o.NotRun))
        {
            await AuditAsync(input.Workflow, input.Mode, o, ct).ConfigureAwait(false);
            if (o.Result.ErrorCode == NotDoneCard.ApprovalRequestFailed && o.Step.Undo is null)
            {
                await ForgetAskedAsync(input.Workflow, o.Step, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task AuditAsync(WorkflowInput run, SoarMode mode, StepOutcome o, CancellationToken ct)
    {
        var record = new AuditRecord(
            TimeGenerated: time.GetUtcNow(),
            IncidentId: run.Incident.IncidentArmId,
            Playbook: run.Playbook,
            Action: o.Step.Undo is null ? o.Step.ActionName : $"{o.Step.ActionName}:rollback",
            Target: o.Step.TargetId,
            Mode: mode.ToString(),
            Decision: $"{(o.Result.Status == ActionStatus.Failed ? "fail" : "skip")}:{o.Result.ErrorCode}",
            ApprovedBy: o.ApprovedBy,
            Result: o.Result.Status.ToString(),
            ErrorCode: o.Result.ErrorCode,
            CorrelationId: run.CorrelationId,
            IdempotencyKey: KeyOf(run, o.Step),
            DurationMs: 0,
            GitSha: build.GitSha);
        try
        {
            await audit.WriteAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Audit write failed for {Action} on {Target} ({CorrelationId})", o.Step.ActionName, o.Step.TargetId, run.CorrelationId);
        }
    }

    /// <summary>Nobody saw the card, or its answer wasn't used, so another run may ask.</summary>
    private async Task ForgetAskedAsync(WorkflowInput run, PlannedStep step, CancellationToken ct)
    {
        try
        {
            await ledger.ClearAskedAsync(KeyOf(run, step), run.InstanceId ?? run.CorrelationId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Couldn't record that approvers weren't asked about {Action} on {Target}", step.ActionName, step.TargetId);
        }
    }
}
