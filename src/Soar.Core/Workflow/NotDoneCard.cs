using Soar.Core.Actions.Incidents;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;

namespace Soar.Core.Workflow;

/// <summary>
/// The card a run ends with when something that should have contained the incident wasn't done (DESIGN.md 5.5, 9.2): the
/// target is protected, it couldn't be checked, the action failed or hasn't taken effect, or nobody decided on the approval. The incident's
/// comment and tags say so too, but nobody is told to go and read those.
/// </summary>
public static class NotDoneCard
{
    public const string ApprovalRequestFailed = "approval-request-failed";

    private const int Listed = 9;
    private const int MaxReason = 120;

    /// <summary>In the order the card lists them: what needs a person soonest comes first.</summary>
    private enum Why
    {
        Protected,
        Failed,
        NotConfirmed,
        NotChecked,
        SharedService,
        Undecided,
        SwitchedOff,
        ReliedOn,
        Closed,
    }

    /// <summary>For a run that couldn't even work out what to do, after every try. One card for each playbook on an incident.</summary>
    public static PlannedStep NotPlanned(WorkflowInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        return new(ActionNames.NotifyTeams, TargetKind.Incident, input.Incident.IncidentArmId, ActionMode.Notify, "The run failed",
            new Dictionary<string, string>
            {
                [NotifyTeamsAction.KindParameter] = nameof(NotifyKind.NotDone),
                [NotifyTeamsAction.PriorityParameter] = input.Incident.Severity == IncidentSeverity.High ? "true" : "false",
                [NotifyTeamsAction.MessageParameter] = $"The kit couldn't work out what to do about this incident, so {input.Playbook} did nothing. "
                    + (input.Playbook == PlaybookTypes.RespondUndo ? "Run the undo playbook again." : "Handle it by hand. The kit only tries again if the incident is sent to it again, for example when an alert joins it.")
                    + $" The error is in Application Insights, under correlation ID {input.CorrelationId}.",
                [NotifyTeamsAction.OnceParameter] = "not-planned",
            });
    }

    /// <summary>
    /// For a run that acted and then couldn't write the incident's comment, after every try. Whoever finds the account disabled
    /// looks at the incident first, and it says nothing. Null when the run did nothing, or it's on record as done by another.
    /// </summary>
    /// <param name="settled">What Defender had only accepted, and what became of it. If it didn't happen, it has a card of its own.</param>
    public static PlannedStep? NoComment(WorkflowInput input, IReadOnlyList<StepOutcome> outcomes, IReadOnlyList<StepOutcome> settled)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(settled);
        var done = outcomes.Where(o => o.Result.Status == ActionStatus.Succeeded && !ActionNames.NotAResponse.Contains(o.Step.ActionName)
            && settled.All(s => s.Step != o.Step || s.Result.Status == ActionStatus.Succeeded)).ToList();
        if (done.Count == 0)
        {
            return null;
        }

        var lines = done.Take(Listed).Select(o => SoarCards.DescribeStep(o.Step, input.Incident)).ToList();
        if (done.Count > Listed)
        {
            lines.Add($"And {done.Count - Listed} more, in the audit table.");
        }

        return new(ActionNames.NotifyTeams, TargetKind.Incident, input.Incident.IncidentArmId, ActionMode.Notify, "The comment couldn't be written",
            new Dictionary<string, string>
            {
                [NotifyTeamsAction.KindParameter] = nameof(NotifyKind.NoComment),
                [NotifyTeamsAction.PriorityParameter] = "false",
                [NotifyTeamsAction.MessageParameter] = $"{(input.Playbook == PlaybookTypes.RespondUndo ? "What's below was undone" : "What's below was done")}, but Sentinel didn't take the comment that says so. "
                    + $"Add it to the incident by hand. The details are in SoarAudit_CL, under correlation ID {input.CorrelationId}.",
                [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(lines),
                [NotifyTeamsAction.OnceParameter] = input.CorrelationId,
            });
    }

    /// <summary>The step that posts the card, or null when everything was done, denied or not needed.</summary>
    public static PlannedStep? For(WorkflowInput input, IReadOnlyList<StepOutcome> outcomes, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(outcomes);
        var missed = outcomes.Select(o => (Outcome: o, Why: Reason(o))).Where(m => m.Why is not null)
            .Select(m => (m.Outcome, Why: m.Why!.Value)).OrderBy(m => m.Why).ToList();
        if (missed.Count == 0)
        {
            return null;
        }

        bool Any(Why why) => missed.Exists(m => m.Why == why);
        var undo = input.Playbook == PlaybookTypes.RespondUndo;
        var kind = Any(Why.Protected) ? NotifyKind.ProtectedTarget
            : missed.TrueForAll(m => m.Why == Why.Undecided) ? NotifyKind.Undecided
            : NotifyKind.NotDone;

        var message = new List<string>();
        if (Any(Why.Protected))
        {
            message.Add("The kit never acts on a protected account or device, so a person has to decide now what to do about it.");
        }

        if (Any(Why.Failed))
        {
            message.Add("Some actions were tried and failed. Check whether they took effect before trying again.");
        }

        if (Any(Why.NotConfirmed))
        {
            message.Add("Defender accepted some actions but hasn't confirmed them. The device may be off or offline: Defender applies them when it's back, and until then "
                + (undo ? "it stays as it is." : "it isn't contained."));
        }

        if (Any(Why.NotChecked))
        {
            message.Add("Some targets couldn't be checked against the protected list, so the kit refused to act on them.");
        }

        if (Any(Why.SharedService))
        {
            message.Add("An address on this incident is one that everybody needs, such as a sign-in page, so the kit won't block it. Don't block it by hand either. "
                + "Look at what the link does: a real sign-in link can ask people to give a malicious app access.");
        }

        if (Any(Why.Undecided))
        {
            message.Add(missed.Where(m => m.Why == Why.Undecided).All(m => m.Outcome.Result.ErrorCode == ApprovalRequestFailed)
                ? "The approval card couldn't be posted, so nobody was asked."
                : $"Nobody who can approve decided within {SoarCards.FormatDuration(timeout)}.");
        }

        if (Any(Why.ReliedOn))
        {
            message.Add("Another incident asked for the same containment since the card was made, so what's marked \"Relied on\" wasn't lifted.");
        }

        if (Any(Why.SwitchedOff))
        {
            message.Add("This playbook was switched off, or set to DryRun, after the kit asked for approval, so what's marked \"Switched off\" wasn't done, although it was approved.");
        }

        if (Any(Why.Closed))
        {
            message.Add("This incident was closed as a false positive or benign after the kit asked for approval, so what's marked \"Incident closed\" wasn't done, although it was approved.");
        }

        if (!missed.TrueForAll(m => m.Why is Why.NotConfirmed or Why.SharedService))
        {
            message.Add(undo
                ? "What's below wasn't undone. If it still needs to be, run the undo playbook again."
                : $"What's below wasn't done{(Any(Why.Failed) ? ", or the kit couldn't tell" : "")}, and this playbook won't try again. If it's still needed, do it in the Defender or Entra portal.");
        }

        // The incident's comment lists every action. This is enough to see what's at stake.
        var lines = missed.Take(Listed).Select(m => Line(m.Outcome, m.Why, input.Incident)).ToList();
        if (missed.Count > Listed)
        {
            lines.Add($"And {missed.Count - Listed} more, listed in the audit table and the incident's comment.");
        }

        return new(ActionNames.NotifyTeams, TargetKind.Incident, input.Incident.IncidentArmId, ActionMode.Notify, "Something wasn't done",
            new Dictionary<string, string>
            {
                [NotifyTeamsAction.KindParameter] = kind.ToString(),
                [NotifyTeamsAction.PriorityParameter] = kind == NotifyKind.ProtectedTarget || (input.Incident.Severity == IncidentSeverity.High && !undo && !missed.TrueForAll(m => m.Why == Why.Closed)) ? "true" : "false",
                [NotifyTeamsAction.MessageParameter] = string.Join(' ', message),
                [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(lines),
                // An incident can gain an alert every few minutes, and each run meets the same protected account again. One
                // card says it. When a person was asked, or approved something that then went wrong, they're owed an answer each
                // time: once per run. Approving an action on a protected target changes nothing, so that isn't news. What isn't
                // done is part of it either way: Defender can report a failure minutes after the run's first card.
                [NotifyTeamsAction.OnceParameter] = string.Join(',', missed.Select(m => Identity(m.Outcome, m.Why)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)
                    .Prepend(missed.Exists(m => m.Why == Why.Undecided || (m.Why != Why.Protected && !string.IsNullOrWhiteSpace(m.Outcome.ApprovedBy))) ? input.CorrelationId : "")
                    .Where(p => p.Length > 0)),
            });
    }

    // For a protected target, only who or what it is: a later run may plan fewer actions on the same account, because approvers
    // were already asked. Otherwise the parameters too: two inbox rules of one user are different things not done.
    private static string Identity(StepOutcome o, Why why) => why == Why.Protected
        ? $"{why}:{o.Step.TargetId}".ToUpperInvariant()
        : $"{why}:{o.Step.ActionName}:{o.Step.TargetId}:{string.Join('&', (o.Step.Parameters ?? new Dictionary<string, string>())
            .Where(p => p.Key != "summary").OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}={p.Value}"))}".ToUpperInvariant();

    private static Why? Reason(StepOutcome o)
    {
        // Leaving an incident open, untagged or unassigned doesn't leave anyone exposed.
        if (ActionNames.NotAResponse.Contains(o.Step.ActionName) || o.Step.ActionName == ActionNames.CloseIncident)
        {
            return null;
        }

        // A step refused while planning wasn't run either, but nobody was asked about it.
        if (o.NotRun && o.Step.Refused is null)
        {
            // A denial is a decision.
            return o.Result.ErrorCode == GuardCodes.Denied ? null : Why.Undecided;
        }

        return (o.Result.Status, o.Result.ErrorCode) switch
        {
            (ActionStatus.Failed, _) => Why.Failed,
            (ActionStatus.Skipped, GuardCodes.Protected) => Why.Protected,
            (ActionStatus.Skipped, GuardCodes.GuardError or GuardCodes.Misconfigured) => Why.NotChecked,
            (ActionStatus.Skipped, GuardCodes.NotConfirmed) => Why.NotConfirmed,
            (ActionStatus.Skipped, GuardCodes.SharedService) => Why.SharedService,
            (ActionStatus.Skipped, GuardCodes.IncidentClosed) => Why.Closed,
            (ActionStatus.Skipped, GuardCodes.PlaybookOff) => Why.SwitchedOff,
            (ActionStatus.Skipped, GuardCodes.ReliedOn) => Why.ReliedOn,
            _ => null,
        };
    }

    // The reason comes first, so a long description can't push it off the card.
    private static string Line(StepOutcome o, Why why, IncidentContext incident)
    {
        var step = SoarCards.DescribeStep(o.Step, incident);
        var label = why switch
        {
            Why.Protected => "Protected",
            Why.Failed => "Failed",
            Why.NotChecked => "Not checked",
            Why.SharedService => "Not blocked",
            _ => null,
        };
        return why == Why.NotConfirmed ? $"Not confirmed: {step}"
            : why == Why.Closed ? $"Incident closed: {step}"
            : why == Why.SwitchedOff ? $"Switched off: {step}"
            : why == Why.ReliedOn ? $"Relied on: {step}"
            : label is null ? step
            : $"{label}: {CardText.Safe(o.Result.Message, MaxReason)} {step}";
    }
}
