using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Parsing;
using Soar.Core.Playbooks;
using Soar.Core.Security;
using Soar.Core.State;
using Soar.Core.Workflow;

namespace Soar.Responder.Intake;

/// <summary>Starts or finds orchestrations. Implemented over <c>DurableTaskClient</c> in the Function app.</summary>
public interface IOrchestrationGateway
{
    /// <summary>
    /// Starts the orchestration unless one with this ID is already running or finished. Returns true if started.
    /// <paramref name="again"/> also starts it when an earlier run finished (for a playbook people run by hand).
    /// </summary>
    Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false);

    /// <summary>True when the instance exists and is still waiting or running.</summary>
    Task<bool> IsRunningAsync(string instanceId, CancellationToken ct);

    Task RaiseApprovalAsync(string instanceId, Core.Approvals.ApprovalDecision decision, CancellationToken ct);
}

public sealed record IntakeResult(int StatusCode, string Message, string? InstanceId = null, string? CorrelationId = null);

/// <summary>
/// Everything the HTTP triggers do, without the Functions runtime, so it's unit-testable:
/// caller check, playbook check, payload parsing and validation, and starting the orchestration.
/// </summary>
public sealed class IncidentIntake(
    CallerAuthorizer callers,
    IOrchestrationGateway orchestrations,
    JsonPlaybookService playbooks,
    IAlertLedger ledger,
    IOptionsMonitor<SoarOptions> options,
    IHostEnvironment environment,
    ILogger<IncidentIntake> logger)
{
    public const int MaxBodyBytes = 4 * 1024 * 1024;

    public async Task<IntakeResult> AcceptIncidentAsync(string? principalHeader, string playbook, string body, CancellationToken ct)
    {
        var caller = Authorize(principalHeader);
        if (caller is not null)
        {
            return caller;
        }

        var undo = playbook == PlaybookTypes.RespondUndo;
        var dispatch = playbook == PlaybookTypes.RespondPlaybooks;
        if (!PlaybookTypes.IsKnown(playbook) && !undo && !dispatch)
        {
            return new(404, "Unknown playbook type.");
        }

        if (body is null)
        {
            return new(400, "Invalid payload.");
        }

        if (Encoding.UTF8.GetByteCount(body) > MaxBodyBytes)
        {
            return new(413, "Body too large.");
        }

        if (!SentinelIncidentParser.TryParse(body, out var incident, out var error))
        {
            logger.LogWarning("Rejected {Playbook} payload: {Error}", playbook, error);
            return new(400, error ?? "Invalid payload.");
        }

        var allowedWorkspace = options.CurrentValue.Callers.AllowedWorkspaceResourceId;
        if (!string.IsNullOrWhiteSpace(allowedWorkspace) && !SentinelIncidentParser.IsInWorkspace(incident!.IncidentArmId, allowedWorkspace))
        {
            logger.LogWarning("Rejected {Playbook} incident {Incident}: workspace does not match configured workspace", playbook, incident.IncidentArmId);
            return new(403, "Incident is not from this deployment's Sentinel workspace.");
        }

        // 202 whatever happens below, unless trying again would help: a Logic App retry or a re-trigger must not fail
        // the run (DESIGN.md 9.4).
        if (undo)
        {
            return Result(await StartAsync(incident!, playbook, new RunStart(IncidentWorkflow.InstanceIdFor(incident!.IncidentArmId, playbook), null, false, false), ct, again: true).ConfigureAwait(false));
        }

        if (incident!.Labels.Contains(IncidentLabels.MergedAway, StringComparer.OrdinalIgnoreCase))
        {
            return new(202, "Defender merged this incident into another one, which has its alerts now.");
        }

        return dispatch ? await DispatchAsync(incident, ct).ConfigureAwait(false) : await RespondAsync(incident, playbook, ct).ConfigureAwait(false);
    }

    private static IntakeResult Result(Started run) =>
        new(202, run.New ? "Accepted." : "Already in progress or done.", run.InstanceId, run.New ? run.CorrelationId : null);

    /// <summary>
    /// Starts a built-in playbook for the alerts it hasn't had yet. Notify is about the incident, so it runs once, and once more
    /// when the incident is High by then: one that began as Low, or as Medium in the night, got no card. The second run says
    /// nothing if there was a card already.
    /// </summary>
    private async Task<IntakeResult> RespondAsync(IncidentContext incident, string playbook, CancellationToken ct)
    {
        var match = playbook == PlaybookTypes.Notify ? new AlertMatch(true, []) : AlertRouting.ForBuiltIn(playbook, incident);
        if (!match.Applies)
        {
            return new(202, $"None of this incident's alerts are ones {playbook} handles.");
        }

        var runs = await StartRunsAsync(incident, playbook, match, await HandledAsync(match.Alerts, ct).ConfigureAwait(false), ct).ConfigureAwait(false);
        if (playbook == PlaybookTypes.Notify && incident.Severity == IncidentSeverity.High && !runs.Any(r => r.New))
        {
            var raised = new RunStart(IncidentWorkflow.InstanceIdFor(incident.IncidentArmId, playbook, ["raised to high"]), null, FollowUp: true, IsNew: true);
            runs.Add(await StartAsync(incident, playbook, raised, ct).ConfigureAwait(false));
        }

        return Result(runs.LastOrDefault(r => r.New) ?? runs[^1]);
    }

    /// <summary>Starts one run for each JSON playbook whose trigger matches. Safe to retry: a playbook that already started isn't started twice.</summary>
    private async Task<IntakeResult> DispatchAsync(IncidentContext incident, CancellationToken ct)
    {
        IReadOnlyList<PlaybookMatch> matches;
        try
        {
            matches = await playbooks.MatchAsync(incident, ct).ConfigureAwait(false);
        }
        catch (PlaybooksUnavailableException ex)
        {
            // Not "no match": 503 makes the Logic App try again instead of dropping the incident.
            logger.LogError(ex, "Playbooks unavailable for {Incident}", incident.IncidentArmId);
            return new(503, "Playbooks aren't available yet. Try again.");
        }

        var handled = await HandledAsync([.. matches.SelectMany(m => m.Alerts)], ct).ConfigureAwait(false);
        foreach (var match in matches)
        {
            await StartRunsAsync(incident, match.Playbook, match.Match, handled, ct).ConfigureAwait(false);
        }

        return new(202, matches.Count == 0 ? "No JSON playbook matches this incident." : $"Matched: {string.Join(", ", matches.Select(m => m.Playbook))}.");
    }

    private Task<IReadOnlyList<HandledAlert>> HandledAsync(IReadOnlyList<IncidentAlert> alerts, CancellationToken ct) =>
        alerts.Count == 0 ? Task.FromResult<IReadOnlyList<HandledAlert>>([]) : ledger.FindAsync([.. alerts.Select(a => a.Id)], ct);

    /// <summary>
    /// The ledger is written before the run starts. If the start then fails, the caller tries again and finds the row,
    /// which leads back to the same run. The other way round, a failed write would lose track of a run that had started.
    /// </summary>
    private async Task<List<Started>> StartRunsAsync(
        IncidentContext incident, string playbook, AlertMatch match, IReadOnlyList<HandledAlert> handled, CancellationToken ct)
    {
        var runs = new List<Started>();
        foreach (var start in AlertRouting.Plan(incident, playbook, match.Alerts, handled))
        {
            runs.Add(await StartAsync(incident, playbook, start, ct, unsure: match.Unsure).ConfigureAwait(false));
        }

        return runs;
    }

    private sealed record Started(bool New, string InstanceId, string CorrelationId);

    private async Task<Started> StartAsync(IncidentContext incident, string playbook, RunStart start, CancellationToken ct, bool again = false, bool unsure = false)
    {
        var correlationId = Guid.NewGuid().ToString();
        HandledAlert[] rows = [.. (start.AlertIds ?? []).Select(a => new HandledAlert(a, playbook, incident.IncidentArmId, start.InstanceId, correlationId))];
        if (start.IsNew && rows.Length > 0)
        {
            // Sentinel can send "created" and "alert added" at the same moment, and both found these alerts free.
            var won = await ledger.ClaimAsync(rows, ct).ConfigureAwait(false);
            if (won.Count == 0)
            {
                logger.LogInformation("{Playbook} for {Incident}: another trigger has these {Alerts} alert(s)", playbook, incident.IncidentArmId, rows.Length);
                return new(false, start.InstanceId, correlationId);
            }

            if (won.Count < rows.Length)
            {
                start = start with { AlertIds = [.. won.Select(r => r.AlertId)], FollowUp = true };
            }
        }

        var input = new WorkflowInput(incident, playbook, correlationId)
        {
            AlertIds = start.AlertIds, FollowUp = start.FollowUp, InstanceId = start.InstanceId, Unsure = unsure,
        };
        var started = await orchestrations.StartIfNewAsync(start.InstanceId, input, ct, again).ConfigureAwait(false);
        if (started && !start.IsNew && rows.Length > 0)
        {
            // It failed before and has started again, with a new correlation ID that undo needs to know about.
            await ledger.AddAsync(rows, ct).ConfigureAwait(false);
        }

        logger.LogInformation("{Playbook} for {Incident}: {Outcome} {InstanceId} ({CorrelationId}), {Alerts} alert(s){FollowUp}",
            playbook, incident.IncidentArmId, started ? "started" : "already exists", start.InstanceId, correlationId, start.AlertIds?.Count ?? 0, start.FollowUp ? ", follow-up" : "");
        return new(started, start.InstanceId, correlationId);
    }

    public async Task<IntakeResult> AcceptApprovalAsync(string? principalHeader, string instanceId, Core.Approvals.ApprovalDecision? decision, CancellationToken ct)
    {
        var caller = Authorize(principalHeader);
        if (caller is not null)
        {
            return caller;
        }

        if (decision is { NotPosted: true })
        {
            // Whatever else it says, this approves nothing.
            decision = new(false, "") { NotPosted = true, CardId = decision.CardId };
        }
        else if (decision is null || string.IsNullOrWhiteSpace(decision.ResponderUpn))
        {
            return new(400, "Body must have approved and responderUpn.");
        }

        if (!IsValidInstanceId(instanceId) || !await orchestrations.IsRunningAsync(instanceId, ct).ConfigureAwait(false))
        {
            return new(404, "No running orchestration with that ID.");
        }

        // The orchestration re-checks the approver (group membership, not self) before acting.
        await orchestrations.RaiseApprovalAsync(instanceId, decision, ct).ConfigureAwait(false);
        return new(202, "Decision received.", instanceId);
    }

    internal IntakeResult? Authorize(string? principalHeader) =>
        Authorize(principalHeader, callers, options.CurrentValue, environment, logger);

    internal static IntakeResult? Authorize(
        string? principalHeader,
        CallerAuthorizer callers,
        SoarOptions config,
        IHostEnvironment environment,
        ILogger logger)
    {
        if (config.Callers.AllowUnauthenticatedLocal && environment.IsDevelopment())
        {
            return null;
        }

        var check = callers.Check(principalHeader);
        if (check.Allowed)
        {
            return null;
        }

        logger.LogWarning("Caller refused: {Reason} (app {AppId})", check.Reason, SanitizeForLog(check.CallerAppId));
        return new(string.IsNullOrWhiteSpace(principalHeader) ? 401 : 403, "Caller not authorised.");
    }

    internal static bool IsValidInstanceId(string? instanceId) =>
        !string.IsNullOrWhiteSpace(instanceId)
        && instanceId.Length <= 100
        && !instanceId.Any(c => char.IsControl(c) || c is '/' or '\\' or '#' or '?');

    private static string? SanitizeForLog(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        var cleaned = string.Concat(value.Take(64).Select(c => char.IsControl(c) ? ' ' : c));
        return value.Length > 64 ? cleaned + "..." : cleaned;
    }
}
