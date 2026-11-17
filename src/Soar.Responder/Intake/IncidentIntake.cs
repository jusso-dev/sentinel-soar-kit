using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Parsing;
using Soar.Core.Security;
using Soar.Core.Workflow;

namespace Soar.Responder.Intake;

/// <summary>Starts or finds orchestrations. Implemented over <c>DurableTaskClient</c> in the Function app.</summary>
public interface IOrchestrationGateway
{
    /// <summary>Starts the orchestration unless one with this ID is already running or finished. Returns true if started.</summary>
    Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct);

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

        if (!PlaybookTypes.IsKnown(playbook))
        {
            return new(404, "Unknown playbook type.");
        }

        if (body.Length > MaxBodyBytes)
        {
            return new(413, "Body too large.");
        }

        if (!SentinelIncidentParser.TryParse(body, out var incident, out var error))
        {
            logger.LogWarning("Rejected {Playbook} payload: {Error}", playbook, error);
            return new(400, error ?? "Invalid payload.");
        }

        var instanceId = IncidentWorkflow.InstanceIdFor(incident!.IncidentArmId, playbook);
        var correlationId = Guid.NewGuid().ToString();
        var started = await orchestrations.StartIfNewAsync(instanceId, new WorkflowInput(incident, playbook, correlationId), ct).ConfigureAwait(false);

        logger.LogInformation("{Playbook} for {Incident}: {Outcome} {InstanceId} ({CorrelationId})",
            playbook, incident.IncidentArmId, started ? "started" : "already exists", instanceId, correlationId);

        // 202 either way: a Logic App retry or a re-trigger must not fail the run (DESIGN.md 9.4).
        return new(202, started ? "Accepted." : "Already in progress or done.", instanceId, started ? correlationId : null);
    }

    public async Task<IntakeResult> AcceptApprovalAsync(string? principalHeader, string instanceId, Core.Approvals.ApprovalDecision? decision, CancellationToken ct)
    {
        var caller = Authorize(principalHeader);
        if (caller is not null)
        {
            return caller;
        }

        if (decision is null || string.IsNullOrWhiteSpace(decision.ResponderUpn))
        {
            return new(400, "Body must have approved and responderUpn.");
        }

        if (string.IsNullOrWhiteSpace(instanceId) || instanceId.Length > 100 || !await orchestrations.IsRunningAsync(instanceId, ct).ConfigureAwait(false))
        {
            return new(404, "No running orchestration with that ID.");
        }

        // The orchestration re-checks the approver (group membership, not self) before acting.
        await orchestrations.RaiseApprovalAsync(instanceId, decision, ct).ConfigureAwait(false);
        return new(202, "Decision received.", instanceId);
    }

    private IntakeResult? Authorize(string? principalHeader)
    {
        if (options.CurrentValue.Callers.AllowUnauthenticatedLocal && environment.IsDevelopment())
        {
            return null;
        }

        var check = callers.Check(principalHeader);
        if (check.Allowed)
        {
            return null;
        }

        logger.LogWarning("Caller refused: {Reason} (app {AppId})", check.Reason, check.CallerAppId);
        return new(principalHeader is null ? 401 : 403, "Caller not authorised.");
    }
}
