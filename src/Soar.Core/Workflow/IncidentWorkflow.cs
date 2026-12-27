using Soar.Core.Actions.Incidents;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;

namespace Soar.Core.Workflow;

/// <summary>Input to one orchestration.</summary>
public sealed record WorkflowInput(IncidentContext Incident, string Playbook, string CorrelationId)
{
    /// <summary>The alerts this run is about. Null means the whole incident.</summary>
    public IReadOnlyList<string>? AlertIds { get; init; }

    /// <summary>These alerts joined an incident this playbook had already handled.</summary>
    public bool FollowUp { get; init; }

    /// <summary>The payload doesn't say which of its alerts the playbook is for (<see cref="AlertMatch.Unsure"/>).</summary>
    public bool Unsure { get; init; }

    /// <summary>This orchestration's own instance ID, so it can tell its approval card from another run's.</summary>
    public string? InstanceId { get; init; }
}

/// <summary>
/// Plan plus the mode and approval timeout captured at the start of the run, and the incident after
/// enrichment (threat intel matches), which is what the comment reports on.
/// </summary>
public sealed record PlanResult(ResponsePlan Plan, SoarMode Mode, TimeSpan ApprovalTimeout, IncidentContext? EnrichedIncident = null);

public sealed record RunStepInput(WorkflowInput Workflow, PlannedStep Step, string? ApprovedBy);

public sealed record WriteBackInput(WorkflowInput Workflow, ResponsePlan Plan, SoarMode Mode, IReadOnlyList<StepOutcome> Outcomes);

public sealed record ValidateApprovalInput(ApprovalDecision Decision, IReadOnlyList<PlannedStep> Steps);

/// <summary>
/// Side-effecting operations the workflow needs. In Azure these are Durable activities and
/// <c>WaitForExternalEvent</c>; in tests they're fakes. Keeping the workflow behind this seam is what
/// makes the orchestration logic testable without the Durable runtime.
/// </summary>
public interface IWorkflowOperations
{
    Task<PlanResult> PlanAsync(WorkflowInput input);
    Task<ActionResult> RunStepAsync(RunStepInput input);
    Task RequestApprovalAsync(ApprovalRequest request);

    /// <summary>Returns null on timeout.</summary>
    Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout);

    Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input);

    /// <summary>Audit rows for the steps approval stopped. On its own, so a comment that has to be retried doesn't write them again.</summary>
    Task AuditNotRunAsync(WriteBackInput input);
    Task WriteBackAsync(WriteBackInput input);

    /// <summary>Replay-safe current time (Durable: <c>CurrentUtcDateTime</c>).</summary>
    DateTimeOffset UtcNow { get; }
}

/// <summary>
/// The orchestration (DESIGN.md 4, steps 4 to 6). Mode is read once at planning; each action also re-reads
/// it, so switching to Off mid-run stops any action that hasn't started. Deterministic: no I/O, clock or randomness except
/// through <see cref="IWorkflowOperations"/>, so it's safe to replay inside a Durable orchestrator.
/// </summary>
public static class IncidentWorkflow
{
    public static async Task<IReadOnlyList<StepOutcome>> RunAsync(WorkflowInput input, string instanceId, IWorkflowOperations ops)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(ops);

        var planned = await ops.PlanAsync(input).ConfigureAwait(true);
        var (plan, mode, timeout) = (planned.Plan, planned.Mode, planned.ApprovalTimeout);
        input = input with { Incident = planned.EnrichedIncident ?? input.Incident };
        var outcomes = new List<StepOutcome>();

        // Kill switch at its strongest: no actions, no approval cards, no incident write-back.
        if (mode == SoarMode.Off)
        {
            return outcomes;
        }

        if (plan is { Quiet: true, Steps.Count: 0 })
        {
            return outcomes;
        }

        {
            var toApprove = new List<PlannedStep>();
            foreach (var step in plan.Steps)
            {
                // A step can have a stricter mode of its own: outside a pilot group, nobody is asked about it either.
                switch (ModePolicy.Resolve(ModePolicy.Cap(mode, step.ModeCap), step.Mode))
                {
                    case StepExecution.Execute:
                    case StepExecution.DryRun:
                        outcomes.Add(new(step, await RunStepSafelyAsync(ops, new(input, step, null)).ConfigureAwait(true)));
                        break;
                    case StepExecution.AwaitApproval:
                        toApprove.Add(step);
                        break;
                }
            }

            if (toApprove.Count > 0)
            {
                // One card at a time: they all answer to this instance, so two open at once couldn't be told apart.
                var deadline = ops.UtcNow + timeout;
                var cards = SoarCards.SplitForApproval(toApprove);
                for (var i = 0; i < cards.Count; i++)
                {
                    outcomes.AddRange(await ApproveAndRunAsync(input, instanceId, plan, cards[i], (i + 1, cards.Count), timeout, deadline, ops).ConfigureAwait(true));
                }
            }
        }

        var writeBack = new WriteBackInput(input, plan, mode, outcomes);
        if (outcomes.Any(o => o.NotRun))
        {
            await ops.AuditNotRunAsync(writeBack).ConfigureAwait(true);
        }

        try
        {
            await ops.WriteBackAsync(writeBack).ConfigureAwait(true);
        }
        finally
        {
            // Even if the comment failed: somebody has to know that containment didn't happen. It comes last so that a run
            // already past its approval when the kit is updated still replays the same steps in the same order.
            if (UndecidedCard(input, outcomes, timeout) is { } card)
            {
                await RunStepSafelyAsync(ops, new(input, card, null)).ConfigureAwait(true);
            }
        }

        return outcomes;
    }

    /// <summary>
    /// The card for actions nobody decided on (DESIGN.md 5.5): the time ran out, the approval card couldn't be posted, or only
    /// people who can't approve answered. Null when there are none. A denial is a decision, so it isn't here.
    /// </summary>
    private static PlannedStep? UndecidedCard(WorkflowInput input, IReadOnlyList<StepOutcome> outcomes, TimeSpan timeout)
    {
        var undecided = outcomes.Where(o => o.NotRun && o.Result.ErrorCode != GuardCodes.Denied).ToList();
        if (undecided.Count == 0)
        {
            return null;
        }

        var undo = input.Playbook == PlaybookTypes.RespondUndo;
        var why = undecided.All(o => o.Result.ErrorCode == ApprovalRequestFailed)
            ? "The approval card couldn't be posted, so nobody was asked."
            : $"Nobody who can approve decided within {SoarCards.FormatDuration(timeout)}.";
        var next = undo
            ? "Nothing below was undone. If it still needs to be, run the undo playbook again."
            : "Nothing below was done, and this playbook won't ask again. If it's still needed, do it in the Defender or Entra portal.";

        // The incident's comment lists every action. This is enough to see what's at stake.
        const int Listed = 9;
        var steps = undecided.Take(Listed).Select(o => SoarCards.DescribeStep(o.Step)).ToList();
        if (undecided.Count > Listed)
        {
            steps.Add($"And {undecided.Count - Listed} more, listed in the incident's comment.");
        }

        return new(ActionNames.NotifyTeams, TargetKind.Incident, input.Incident.IncidentArmId, ActionMode.Notify, "Nobody decided on the approval",
            new Dictionary<string, string>
            {
                [NotifyTeamsAction.KindParameter] = nameof(NotifyKind.Undecided),
                [NotifyTeamsAction.PriorityParameter] = input.Incident.Severity == IncidentSeverity.High && !undo ? "true" : "false",
                [NotifyTeamsAction.MessageParameter] = $"{why} {next}",
                [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(steps),
            });
    }

    private const string ApprovalRequestFailed = "approval-request-failed";

    /// <summary>A card is posted at most this many times when the answer can't be accepted.</summary>
    public const int MaxApprovalRounds = 3;

    private static async Task<List<StepOutcome>> ApproveAndRunAsync(
        WorkflowInput input, string instanceId, ResponsePlan plan, IReadOnlyList<PlannedStep> steps, (int Number, int Of) card,
        TimeSpan timeout, DateTimeOffset deadline, IWorkflowOperations ops)
    {
        var notes = plan.Notes.ToList();
        ApprovalDecision? decision = null;
        for (var round = 1; ; round++)
        {
            var remaining = deadline - ops.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                return Skip(steps, GuardCodes.TimedOut, $"No valid approval within {timeout}. No action taken.");
            }

            try
            {
                await ops.RequestApprovalAsync(new ApprovalRequest(
                    instanceId, input.Incident.IncidentArmId, input.Incident.Title, input.Incident.Severity,
                    steps, [.. notes], remaining, input.CorrelationId)
                {
                    Playbook = input.Playbook,
                    Incident = input.Incident,
                    Card = card.Number,
                    Cards = card.Of,
                }).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Still write the comment, so the auto steps that already ran are on the incident.
                return Fail(steps, ApprovalRequestFailed, $"The approval card couldn't be posted ({ex.GetType().Name}). No action taken.");
            }

            decision = await ops.WaitForApprovalAsync(remaining).ConfigureAwait(true);
            if (decision is null)
            {
                return Skip(steps, GuardCodes.TimedOut, $"No approval within {timeout}. No action taken.");
            }

            var check = await ops.ValidateApprovalAsync(new(decision, steps)).ConfigureAwait(true);
            if (check.Valid)
            {
                break;
            }

            // A Teams card takes one answer. If someone who can't decide answered it (approve or deny), post a new
            // card for the time left, so they can neither approve nor cancel containment. The same when the check itself
            // failed: a fault in Graph shouldn't throw away an approver's decision.
            var retry = check.Code is GuardCodes.NotApprover or GuardCodes.SelfApproval or GuardCodes.GuardError && round < MaxApprovalRounds;
            if (!retry)
            {
                return Skip(steps, check.Code ?? GuardCodes.Denied, check.Reason ?? "Approval refused.");
            }

            notes.Add($"Response from {decision.ResponderUpn} not accepted: {check.Reason} Card posted again.");
        }

        var outcomes = new List<StepOutcome>();
        foreach (var step in steps)
        {
            var result = await RunStepSafelyAsync(ops, new(input, step, decision.ResponderUpn)).ConfigureAwait(true);
            outcomes.Add(new(step, result, decision.ResponderUpn));
        }

        return outcomes;
    }

    private static List<StepOutcome> Skip(IReadOnlyList<PlannedStep> steps, string code, string message) =>
        [.. steps.Select(s => new StepOutcome(s, ActionResult.Skipped(message, code), NotRun: true))];

    private static List<StepOutcome> Fail(IReadOnlyList<PlannedStep> steps, string code, string message) =>
        [.. steps.Select(s => new StepOutcome(s, ActionResult.Failed(message, code), NotRun: true))];

    /// <summary>
    /// The action writes its own audit row; this only keeps one failed activity (host crash, timeout) from
    /// skipping the remaining steps and the incident write-back.
    /// </summary>
    private static async Task<ActionResult> RunStepSafelyAsync(IWorkflowOperations ops, RunStepInput input)
    {
        try
        {
            return await ops.RunStepAsync(input).ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ActionResult.Failed($"{input.Step.ActionName} didn't complete ({ex.GetType().Name}). Check the audit table before retrying.", "activity-failed");
        }
    }

    /// <summary>One orchestration per incident and playbook (DESIGN.md 9.4). Durable instance IDs can't contain '/'.</summary>
    public static string InstanceIdFor(string incidentArmId, string playbook) => InstanceIdFor(incidentArmId, playbook, []);

    /// <summary>One orchestration per incident, playbook and set of alerts, so the same trigger sent twice starts one run.</summary>
    public static string InstanceIdFor(string incidentArmId, string playbook, IReadOnlyCollection<string> alertIds)
    {
        var alerts = string.Join(',', alertIds.Select(a => a.ToUpperInvariant()).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        var hash = State.IdempotencyKey.Compute(incidentArmId, playbook, alerts.Length == 0 ? "orchestration" : $"orchestration:{alerts}");
        return $"{playbook}-{hash[..32]}";
    }
}
