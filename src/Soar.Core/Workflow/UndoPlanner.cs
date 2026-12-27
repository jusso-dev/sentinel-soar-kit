using Soar.Core.Actions;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Core.Workflow;

/// <summary>
/// Plans the undo playbook: reverse everything reversible the kit did on this incident, newest first, all on one
/// approval card. An approver can deny, and nothing runs without one (docs/runbook.md).
///
/// If Defender merged another incident into this one, what the kit did for the alerts that came with it is included.
/// It's recorded against the old incident, which people can't open in the Defender portal any more.
/// </summary>
public sealed class UndoPlanner(IActionHistory history, IActionCatalog actions, IAlertLedger ledger)
{
    private async Task<IEnumerable<ActionRecord>> RecordsAsync(IncidentContext incident, CancellationToken ct)
    {
        var records = (await history.ListAsync(incident.IncidentArmId, ct).ConfigureAwait(false)).ToList();
        var alertIds = incident.Alerts.Select(a => a.Id).Where(id => !string.IsNullOrWhiteSpace(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (alertIds.Count > 0)
        {
            var handled = await ledger.FindAsync(alertIds, ct).ConfigureAwait(false);
            foreach (var other in handled.Where(h => !string.Equals(h.IncidentArmId, incident.IncidentArmId, StringComparison.OrdinalIgnoreCase))
                .GroupBy(h => h.IncidentArmId, StringComparer.OrdinalIgnoreCase))
            {
                // Only the runs these alerts were in. If someone moved one alert here, the rest of the old incident stays as it is.
                var runs = other.Select(h => h.CorrelationId).ToHashSet(StringComparer.Ordinal);
                records.AddRange((await history.ListAsync(other.Key, ct).ConfigureAwait(false)).Where(r => runs.Contains(r.CorrelationId)));
            }
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return records.OrderBy(r => r.At).Reverse().Where(r => seen.Add(InMemoryActionHistory.KeyOf(r)));
    }

    public async Task<ResponsePlan> PlanAsync(IncidentContext incident, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var steps = new List<PlannedStep>();
        foreach (var record in await RecordsAsync(incident, ct).ConfigureAwait(false))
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
