using Microsoft.Extensions.Logging;
using Soar.Core.Abstractions;
using Soar.Core.Actions;
using Soar.Core.Actions.Email;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Queries;
using Soar.Core.State;

namespace Soar.Core.Workflow;

/// <summary>
/// Plans the undo playbook: reverse everything reversible the kit did on this incident, newest first, all on one
/// approval card. An approver can deny, and nothing runs without one (docs/runbook.md).
///
/// If Defender merged another incident into this one, what the kit did for the alerts that came with it is included.
/// It's recorded against the old incident, which people can't open in the Defender portal any more.
///
/// An account is enabled or it isn't, whichever incident disabled it. When another incident counts on the same containment, the
/// card says so on that step: the person who approves decides for both.
/// </summary>
public sealed class UndoPlanner(
    IActionHistory history, IActionCatalog actions, IAlertLedger ledger, ISentinelLogsClient logs, IUserDirectory directory, ILogger<UndoPlanner> logger)
{
    /// <summary>As long as the audit table can be queried.</summary>
    private static readonly TimeSpan AuditWindow = TimeSpan.FromDays(90);

    private const int MaxNamed = 3;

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
        var (steps, notes) = (new List<PlannedStep>(), new List<string>());
        foreach (var record in await RecordsAsync(incident, ct).ConfigureAwait(false))
        {
            if (record.Parameters?.GetValueOrDefault(SoftDeleteEmailAction.FromParameter) == SoftDeleteEmailAction.Unknown)
            {
                notes.Add($"Email {record.TargetId} isn't put back for {record.Parameters.GetValueOrDefault(SoftDeleteEmailAction.RecipientsParameter)}: the kit doesn't know where it was, "
                    + "and Defender may have removed it before the kit did. If they should have it, find it in Explorer.");
            }
            else if (actions.TryGet(record.ActionName, out var action) && action.CanUndo)
            {
                steps.Add(new PlannedStep(record.ActionName, action.TargetKind, record.TargetId, ActionMode.RequiresApproval,
                    $"{(record.Unsure ? "Its answer got lost, so it may not have been done, and undoing it also undoes the same change if a person made it since. Tried" : "Done")} {(record.At is { } at ? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) + " UTC" : "earlier")}",
                    record.Parameters, Undo: record));
            }
        }

        if (steps.Count == 0)
        {
            return new ResponsePlan(PlaybookTypes.RespondUndo, steps, notes.Count > 0 ? notes : ["Nothing on this incident can be undone: the kit took no reversible action, or it was already undone."]);
        }

        try
        {
            return new ResponsePlan(PlaybookTypes.RespondUndo, await WithOthersAsync(incident, steps, ct).ConfigureAwait(false), notes);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Undo may be urgent, so it isn't held up. The approver has to know that nobody looked.
            logger.LogWarning(ex, "Couldn't look for other incidents that rely on what {Incident} would undo", incident.IncidentArmId);
            return new ResponsePlan(PlaybookTypes.RespondUndo, steps, [.. notes, $"Couldn't check whether other incidents rely on this containment ({ex.GetType().Name}). Look for the same accounts and devices before approving."]);
        }
    }

    /// <summary>Says on each step which other incidents rely on it.</summary>
    private async Task<List<PlannedStep>> WithOthersAsync(IncidentContext incident, List<PlannedStep> steps, CancellationToken ct)
    {
        // One incident can know a user by object ID and another by sign-in name.
        var names = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in steps.Select(s => (s.TargetId, s.TargetKind)).Distinct())
        {
            var user = target.TargetKind == TargetKind.User ? await directory.GetUserAsync(target.TargetId, ct).ConfigureAwait(false) : null;
            names[target.TargetId] = new(new[] { target.TargetId, user?.Id, user?.UserPrincipalName }.OfType<string>().Where(n => n.Length > 0), StringComparer.OrdinalIgnoreCase);
        }

        string[] mine = [incident.IncidentArmId, .. steps.Select(s => s.Undo!.IncidentArmId)];
        var rows = await logs.QueryAsync(
            SentinelQueries.AlsoRelyingOn(
                [.. mine.Distinct(StringComparer.OrdinalIgnoreCase)],
                [.. steps.Select(s => s.ActionName).Distinct(StringComparer.Ordinal)],
                [.. names.Values.SelectMany(n => n).Distinct(StringComparer.OrdinalIgnoreCase)],
                AuditWindow),
            AuditWindow, ct).ConfigureAwait(false);

        return [.. steps.Select(step =>
        {
            var others = rows.Where(r => r.Str("ActionName") == step.ActionName && r.Str("Target") is { } t && names[step.TargetId].Contains(t))
                .Select(r => (r.Int("IncidentNumber") is var n and > 0 ? $"incident {n}" : $"incident {r.Str("IncidentName")}") + (r.Str("Status") is { Length: > 0 } status ? $" ({status})" : ""))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return others.Count == 0 ? step : step with
            {
                Reason = $"{step.Reason}. CAREFUL: {string.Join(", ", others.Take(MaxNamed))}{(others.Count > MaxNamed ? $" and {others.Count - MaxNamed} more" : "")} also rel{(others.Count == 1 ? "ies" : "y")} on this, and undoing it lifts it there too",
            };
        })];
    }
}
