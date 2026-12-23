using Soar.Core.Approvals;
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
                switch (ModePolicy.Resolve(mode, step.Mode))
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
                outcomes.AddRange(await ApproveAndRunAsync(input, instanceId, plan, toApprove, timeout, ops).ConfigureAwait(true));
            }
        }

        await ops.WriteBackAsync(new(input, plan, mode, outcomes)).ConfigureAwait(true);
        return outcomes;
    }

    /// <summary>Cards posted at most this many times when people outside SOAR-Approvers answer.</summary>
    public const int MaxApprovalRounds = 3;

    private static async Task<List<StepOutcome>> ApproveAndRunAsync(
        WorkflowInput input, string instanceId, ResponsePlan plan, List<PlannedStep> steps, TimeSpan timeout, IWorkflowOperations ops)
    {
        var deadline = ops.UtcNow + timeout;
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
                }).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Still write the comment, so the auto steps that already ran are on the incident.
                return Fail(steps, "approval-request-failed", $"The approval card couldn't be posted ({ex.GetType().Name}). No action taken.");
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
            // card for the time left, so they can neither approve nor cancel containment.
            var retry = check.Code is GuardCodes.NotApprover or GuardCodes.SelfApproval && round < MaxApprovalRounds;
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

    private static List<StepOutcome> Skip(List<PlannedStep> steps, string code, string message) =>
        [.. steps.Select(s => new StepOutcome(s, ActionResult.Skipped(message, code), NotRun: true))];

    private static List<StepOutcome> Fail(List<PlannedStep> steps, string code, string message) =>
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
        var alerts = string.Join(',', alertIds.Select(a => a.ToUpperInvariant()).Order(StringComparer.Ordinal));
        var hash = State.IdempotencyKey.Compute(incidentArmId, playbook, alerts.Length == 0 ? "orchestration" : $"orchestration:{alerts}");
        return $"{playbook}-{hash[..32]}";
    }
}
