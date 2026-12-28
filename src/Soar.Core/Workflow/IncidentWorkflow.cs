using System.Globalization;
using System.Runtime.ExceptionServices;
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

/// <summary>The outcomes of actions Defender accepted, to see what became of them.</summary>
public sealed record ConfirmInput(WorkflowInput Workflow, IReadOnlyList<StepOutcome> Submitted);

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

    /// <summary>One result per submitted outcome, in order. Null where it isn't known yet.</summary>
    Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input);
    Task WriteConfirmationAsync(WriteBackInput input);
    Task DelayAsync(TimeSpan delay);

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

        PlanResult planned;
        try
        {
            planned = await ops.PlanAsync(input).ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Sentinel was told the incident was accepted, so nobody would look. The run still fails, and the next trigger tries again.
            await RunStepSafelyAsync(ops, new(input, NotDoneCard.NotPlanned(input), null)).ConfigureAwait(true);
            throw;
        }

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
                if (step.Refused is { } refused)
                {
                    outcomes.Add(new(step, ActionResult.Skipped(refused.Reason ?? "Refused by guard.", refused.Code), NotRun: true));
                    continue;
                }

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

        // A comment that can't be written fails the run, but only at the end: somebody still has to know that containment
        // didn't happen, and an isolation Defender has accepted still has to be followed up.
        ExceptionDispatchInfo? unwritten = null;
        try
        {
            await ops.WriteBackAsync(writeBack).ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unwritten = ExceptionDispatchInfo.Capture(ex);
        }

        // After the comment, so that a run already past its approval when the kit is updated still replays the same steps in
        // the same order.
        if (NotDoneCard.For(input, outcomes, timeout) is { } card)
        {
            await RunStepSafelyAsync(ops, new(input, card, null)).ConfigureAwait(true);
        }

        var settled = new List<StepOutcome>();
        try
        {
            await ConfirmAsync(input, plan, mode, outcomes, settled, timeout, ops).ConfigureAwait(true);
        }
        finally
        {
            // Last, for the same reason: a run that was following up an isolation during the update replays as before.
            if (unwritten is not null && NotDoneCard.NoComment(input, outcomes, settled) is { } silent)
            {
                await RunStepSafelyAsync(ops, new(input, silent, null)).ConfigureAwait(true);
            }
        }

        unwritten?.Throw();
        return outcomes;
    }

    /// <summary>
    /// How long to wait before each look at what became of a submitted containment action: after 1, 5 and 15 minutes. A device
    /// that's online has usually done it by the first.
    /// </summary>
    public static IReadOnlyList<TimeSpan> ConfirmDelays { get; } = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(4), TimeSpan.FromMinutes(10)];

    /// <summary>
    /// Defender answers "accepted" to an isolation and carries it out later, or never: the device can be off, or the action can
    /// fail. The first comment says submitted. This says whether it happened, and posts a card when it didn't (DESIGN.md 6.3).
    /// </summary>
    /// <param name="settled">Gets what became of each, even when the comment about it can't be written.</param>
    private static async Task ConfirmAsync(
        WorkflowInput input, ResponsePlan plan, SoarMode mode, IReadOnlyList<StepOutcome> outcomes, List<StepOutcome> settled, TimeSpan timeout, IWorkflowOperations ops)
    {
        var waiting = outcomes.Where(o => o is { NotRun: false, Result: { Status: ActionStatus.Succeeded, ExternalId: not null } }
            && ActionNames.Confirmed.Contains(o.Step.ActionName)).ToList();
        if (waiting.Count == 0)
        {
            return;
        }

        foreach (var delay in ConfirmDelays)
        {
            await ops.DelayAsync(delay).ConfigureAwait(true);
            IReadOnlyList<ActionResult?> results;
            try
            {
                results = await ops.ConfirmAsync(new(input, waiting)).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Not knowing is the same as not yet: look again, and say so at the end.
                continue;
            }

            var looked = waiting.Zip(results).ToList();
            settled.AddRange(looked.Where(x => x.Second is not null).Select(x => x.First with { Result = x.Second! }));
            waiting = [.. looked.Where(x => x.Second is null).Select(x => x.First)];
            if (waiting.Count == 0)
            {
                break;
            }
        }

        settled.AddRange(waiting.Select(o => o with
        {
            Result = ActionResult.Skipped("Defender accepted this but hasn't confirmed it. The device may be off or offline; Defender applies it when the device is back.", GuardCodes.NotConfirmed),
        }));

        try
        {
            await ops.WriteConfirmationAsync(new(input, plan, mode, settled)).ConfigureAwait(true);
        }
        finally
        {
            if (NotDoneCard.For(input, settled, timeout) is { } card)
            {
                await RunStepSafelyAsync(ops, new(input, card, null)).ConfigureAwait(true);
            }
        }
    }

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

            var cardId = string.Create(CultureInfo.InvariantCulture, $"{card.Number}.{round}");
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
                    CardId = cardId,
                }).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Still write the comment, so the auto steps that already ran are on the incident.
                return Fail(steps, NotDoneCard.ApprovalRequestFailed, $"The approval card couldn't be posted ({ex.GetType().Name}). No action taken.");
            }

            decision = await ops.WaitForApprovalAsync(remaining).ConfigureAwait(true);

            // The Logic App sends a decision again when the reply gets lost, and a card can be posted twice. The second answer
            // waits in the queue, and would approve the next card, whose actions nobody has seen.
            while (decision?.CardId is { } answered && answered != cardId)
            {
                remaining = deadline - ops.UtcNow;
                decision = remaining > TimeSpan.Zero ? await ops.WaitForApprovalAsync(remaining).ConfigureAwait(true) : null;
            }

            if (decision is null)
            {
                return Skip(steps, GuardCodes.TimedOut, $"No approval within {timeout}. No action taken.");
            }

            if (decision.NotPosted)
            {
                // The usual cause is an expired Teams connection. Waiting the rest of the time would only delay telling somebody.
                return Fail(steps, NotDoneCard.ApprovalRequestFailed, "Teams didn't take the approval card, so nobody was asked. No action taken.");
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
