using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.State;
using Soar.Core.Workflow;

namespace Soar.Core.Playbooks;

/// <param name="Match">The alerts its trigger matched. None means the whole incident.</param>
public sealed record PlaybookMatch(string Playbook, AlertMatch Match)
{
    public IReadOnlyList<IncidentAlert> Alerts => Match.Alerts;
}

/// <summary>Matches incidents to the client's JSON playbooks, and plans a run of one.</summary>
public sealed class JsonPlaybookService(
    IPlaybookSource source,
    EnrichmentService enrichment,
    PlaybookLookupRunner lookups,
    PlaybookPlanner planner,
    IRunLimiter limiter,
    IOptionsMonitor<SoarOptions> options,
    TimeProvider time,
    ILogger<JsonPlaybookService> logger)
{
    /// <summary>
    /// The playbooks whose trigger matches, and the alerts each matched. Throws <see cref="PlaybooksUnavailableException"/>
    /// when none could ever be loaded.
    /// </summary>
    public async Task<IReadOnlyList<PlaybookMatch>> MatchAsync(IncidentContext incident, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(incident);

        // Never on alerts the kit raised about itself (IncidentLabels.RaisedByKit says why). The tag alone isn't enough
        // to skip the incident: when Defender merges incidents, the tag moves to one with a real attack on it.
        var real = incident.Alerts.Where(a => !KitAuditRules.Raised(a)).ToList();
        var some = real.Count < incident.Alerts.Count;
        if ((some && real.Count == 0) || (!some && incident.Labels.Contains(IncidentLabels.RaisedByKit, StringComparer.OrdinalIgnoreCase)))
        {
            return [];
        }

        var candidate = some ? incident with { Alerts = real } : incident;
        var set = await source.GetAsync(ct).ConfigureAwait(false);
        return [.. set.Playbooks.Select(p => (p.Definition.Id, Match: p.Definition.Trigger.Match(candidate)))
            .Where(m => m.Match.Applies).Select(m => new PlaybookMatch(m.Id, m.Match))];
    }

    public async Task<PlanResult> PlanAsync(WorkflowInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var config = options.CurrentValue;
        var set = await source.GetAsync(ct).ConfigureAwait(false);
        if (set.Find(input.Playbook) is not { } active)
        {
            // Switched off or removed in Git between the trigger and now.
            return new PlanResult(new ResponsePlan(input.Playbook, [], [$"Playbook {input.Playbook} is no longer switched on for this client, so nothing was done."]),
                config.Mode, config.Approvals.TimeoutFor(input.Incident.Severity), input.Incident);
        }

        var playbook = active.Definition;
        var incident = await enrichment.EnrichAsync(input.Incident, playbook.Id, ct, PlaybookPlanner.SourcesFor(playbook)).ConfigureAwait(false);
        incident = await lookups.RunAsync(incident, playbook.Lookups, ct).ConfigureAwait(false);

        var plan = planner.Plan(playbook, incident, new PlanOptions(active.Mode, await IsOverLimitAsync(playbook, ct).ConfigureAwait(false)));
        plan = plan with { Notes = [$"Playbook \"{playbook.Name}\" (owner {playbook.Owner}), Git commit {Short(set.Commit)}.", .. plan.Notes] };
        return new PlanResult(plan, ModePolicy.Cap(config.Mode, active.Mode), playbook.ApprovalTimeout ?? config.Approvals.TimeoutFor(incident.Severity), incident);
    }

    /// <summary>
    /// The mode the client gives this playbook now: Off when it was switched off or deleted. Null when that can't be told, or
    /// when it's still wanted and this release can't read its newest version.
    /// </summary>
    public async Task<SoarMode?> ModeNowAsync(string id, CancellationToken ct)
    {
        try
        {
            var set = await source.GetAsync(ct).ConfigureAwait(false);
            return set.Find(id) is { } active ? active.Mode
                : set.Rejected.Any(r => r.StartsWith(id + ":", StringComparison.Ordinal)) ? null
                : SoarMode.Off;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Couldn't check whether playbook {Playbook} is still switched on", id);
            return null;
        }
    }

    private async Task<bool> IsOverLimitAsync(PlaybookDefinition playbook, CancellationToken ct)
    {
        try
        {
            return await limiter.CountAsync(playbook.Id, time.GetUtcNow(), ct).ConfigureAwait(false) > playbook.MaxRunsPerHour;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Can't tell whether it's running away, so let a person decide.
            logger.LogError(ex, "Run count failed for playbook {Playbook}; treating it as over its limit", playbook.Id);
            return true;
        }
    }

    private static string Short(string? commit) =>
        string.IsNullOrWhiteSpace(commit) ? "unknown" : commit.Length > 7 ? commit[..7] : commit;
}
