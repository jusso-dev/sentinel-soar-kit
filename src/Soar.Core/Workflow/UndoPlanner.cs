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

    public async Task<ResponsePlan> PlanAsync(IncidentContext incident, CancellationToken ct) =>
        (await PlanForWorkflowAsync(incident, ct).ConfigureAwait(false)).Plan;

    /// <summary>
    /// Plans the undo steps and resolves user display names best-effort onto the incident so approval cards and
    /// comments name the account instead of showing only an Entra object ID.
    /// </summary>
    public async Task<(ResponsePlan Plan, IncidentContext EnrichedIncident)> PlanForWorkflowAsync(IncidentContext incident, CancellationToken ct)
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
            return (new ResponsePlan(PlaybookTypes.RespondUndo, steps, notes.Count > 0 ? notes : ["Nothing on this incident can be undone: the kit took no reversible action, or it was already undone."]), incident);
        }

        // Resolve user targets once so both the other-incidents lookup and the approval card know the UPN, even if
        // querying Sentinel logs fails below.
        var (names, resolvedAccounts, unresolvedUsers) = await ResolveTargetsAsync(steps, ct).ConfigureAwait(false);
        var enriched = AttachAccounts(incident, resolvedAccounts);
        if (unresolvedUsers.Count > 0)
        {
            notes.Add($"Couldn't look up {string.Join(", ", unresolvedUsers)} in Entra ID, so checks for other incidents relying on this containment may have missed incidents recorded under a different identifier.");
        }

        try
        {
            steps = await WithOthersAsync(incident, steps, names, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Undo may be urgent, so it isn't held up. The approver has to know that nobody looked.
            logger.LogWarning(ex, "Couldn't look for other incidents that rely on what {Incident} would undo", incident.IncidentArmId);
            notes.Add($"Couldn't check whether other incidents rely on this containment ({ex.GetType().Name}). Look for the same accounts and devices before approving.");
        }

        return (new ResponsePlan(PlaybookTypes.RespondUndo, await WithLatestAsync(incident, steps, names, ct).ConfigureAwait(false), notes), enriched);
    }

    /// <summary>
    /// Adds an incident that only just asked for the same thing and isn't in the audit table yet, and remembers which ones the
    /// card names.
    /// </summary>
    private async Task<List<PlannedStep>> WithLatestAsync(IncidentContext incident, List<PlannedStep> steps, Dictionary<string, HashSet<string>> names, CancellationToken ct)
    {
        var result = new List<PlannedStep>();
        foreach (var step in steps)
        {
            var listed = step.Acknowledged?.ToList() ?? [];
            var changed = step;
            try
            {
                if (actions.TryGet(step.ActionName, out var action))
                {
                    var newer = (await action.ReliedOnByAsync(step.Undo!, names[step.TargetId], ct).ConfigureAwait(false))
                        .Where(i => !string.Equals(i, incident.IncidentArmId, StringComparison.OrdinalIgnoreCase))
                        .Select(NameOf).Where(n => !listed.Contains(n)).ToList();
                    if (newer.Count > 0)
                    {
                        listed.AddRange(newer);
                        var also = $"incident {Named([.. Enumerable.Reverse(newer)])} also asked for this, and undoing it lifts it there too";
                        changed = changed with { Reason = $"{changed.Reason}. CAREFUL: {also}", Warning = changed.Warning is null ? also : $"{changed.Warning}; {also}" };
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Couldn't check what last asked for {Action} on {Target}", step.ActionName, step.TargetId);
            }

            result.Add(changed with { Acknowledged = listed });
        }

        return result;
    }

    /// <summary>
    /// Null when the undo may go ahead. An account can be back in an incident while the card to enable it is still open, and the
    /// approver can't know that.
    /// </summary>
    public async Task<ActionResult?> ReliedOnSinceAsync(PlannedStep step, IncidentContext incident, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(step);
        ArgumentNullException.ThrowIfNull(incident);
        if (step.Acknowledged is not { } told || step.Undo is not { } record || !actions.TryGet(step.ActionName, out var action))
        {
            return null;
        }

        try
        {
            var (names, _, _) = await ResolveTargetsAsync([step], ct).ConfigureAwait(false);
            var other = (await action.ReliedOnByAsync(record, names[step.TargetId], ct).ConfigureAwait(false))
                .LastOrDefault(i => !string.Equals(i, incident.IncidentArmId, StringComparison.OrdinalIgnoreCase) && !told.Contains(NameOf(i), StringComparer.OrdinalIgnoreCase));
            return other is null
                ? null
                : ActionResult.Skipped($"Not undone: incident {NameOf(other)} has asked for the same since the card was made. Run undo again, and the card will name it.", GuardCodes.ReliedOn);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Couldn't check what last asked for {Action} on {Target}", step.ActionName, step.TargetId);
            return ActionResult.Skipped("Not undone: the kit couldn't check whether another incident has asked for the same since the card was made. Run undo again.", GuardCodes.GuardError);
        }
    }

    private static string NameOf(string incidentArmId) => incidentArmId.TrimEnd('/').Split('/')[^1].ToLowerInvariant();

    private async Task<(Dictionary<string, HashSet<string>> Names, List<AccountEntity> Accounts, List<string> UnresolvedUsers)> ResolveTargetsAsync(List<PlannedStep> steps, CancellationToken ct)
    {
        var names = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var accounts = new List<AccountEntity>();
        var unresolved = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var step in steps)
        {
            if (!seen.Add($"{step.TargetKind}|{step.TargetId}"))
            {
                continue;
            }

            DirectoryUser? user = null;
            if (step.TargetKind == TargetKind.User)
            {
                try
                {
                    user = await directory.GetUserAsync(step.TargetId, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Couldn't resolve user {Target} while planning undo", step.TargetId);
                    unresolved.Add(step.TargetId);
                }
            }

            names[step.TargetId] = new(new[] { step.TargetId, user?.Id, user?.UserPrincipalName }.OfType<string>().Where(n => n.Length > 0), StringComparer.OrdinalIgnoreCase);
            if (user is not null && !string.IsNullOrWhiteSpace(user.UserPrincipalName))
            {
                var objectId = Validation.EntityValidator.IsGuid(step.TargetId) ? step.TargetId : user.Id;
                accounts.Add(new AccountEntity(user.UserPrincipalName, objectId));
            }
        }

        return (names, accounts, unresolved);
    }

    private static IncidentContext AttachAccounts(IncidentContext incident, List<AccountEntity> resolved)
    {
        if (resolved.Count == 0)
        {
            return incident;
        }

        var updated = incident.Accounts.ToList();
        var changed = false;
        foreach (var account in resolved)
        {
            var idx = updated.FindIndex(a =>
                (!string.IsNullOrWhiteSpace(account.ObjectId) && string.Equals(a.ObjectId, account.ObjectId, StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrWhiteSpace(account.Upn) && string.Equals(a.Upn, account.Upn, StringComparison.OrdinalIgnoreCase)));
            if (idx >= 0)
            {
                if (string.IsNullOrWhiteSpace(updated[idx].Upn) && !string.IsNullOrWhiteSpace(account.Upn))
                {
                    updated[idx] = updated[idx] with { Upn = account.Upn };
                    changed = true;
                }
            }
            else
            {
                updated.Add(account);
                changed = true;
            }
        }

        return changed ? incident with { Accounts = updated } : incident;
    }

    /// <summary>A few by name and how many besides, so that nobody takes the few for all of them.</summary>
    private static string Named(List<string> incidents) =>
        string.Join(", ", incidents.Take(MaxNamed)) + (incidents.Count > MaxNamed ? $" and {incidents.Count - MaxNamed} more" : "");

    private static string Also(List<string> others) =>
        $"{Named(others)} also rel{(others.Count == 1 ? "ies" : "y")} on this, and undoing it lifts it there too";

    /// <summary>Says on each step which other incidents rely on it.</summary>
    private async Task<List<PlannedStep>> WithOthersAsync(IncidentContext incident, List<PlannedStep> steps, Dictionary<string, HashSet<string>> names, CancellationToken ct)
    {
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
            var named = rows.Where(r => r.Str("ActionName") == step.ActionName && r.Str("Target") is { } t && names[step.TargetId].Contains(t))
                .Select(r => r.Str("IncidentName")?.ToLowerInvariant()).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            return others.Count == 0 ? step : step with
            {
                Reason = $"{step.Reason}. CAREFUL: {Also(others)}",
                Warning = Also(others),
                Acknowledged = named,
            };
        })];
    }
}
