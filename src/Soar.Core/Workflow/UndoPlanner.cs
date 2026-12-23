using Soar.Core.Actions;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Core.Workflow;

/// <summary>
/// Plans the undo playbook: reverse everything reversible the kit did on this incident, newest first, all on one
/// approval card. An approver can deny, and nothing runs without one (docs/runbook.md).
/// </summary>
public sealed class UndoPlanner(IActionHistory history, IActionCatalog actions)
{
    public async Task<ResponsePlan> PlanAsync(IncidentContext incident, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var steps = new List<PlannedStep>();
        foreach (var record in (await history.ListAsync(incident.IncidentArmId, ct).ConfigureAwait(false)).Reverse())
        {
            if (actions.TryGet(record.ActionName, out var action) && action.CanUndo)
            {
                steps.Add(new PlannedStep(record.ActionName, action.TargetKind, record.TargetId, ActionMode.RequiresApproval,
                    $"Done {(record.At is { } at ? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) + " UTC" : "earlier")}",
                    record.Parameters, Undo: record));
            }
        }

        return new ResponsePlan(PlaybookTypes.RespondUndo, steps,
            steps.Count == 0 ? ["Nothing on this incident can be undone: the kit took no reversible action, or it was already undone."] : []);
    }
}
