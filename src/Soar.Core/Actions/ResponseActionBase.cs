using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.State;

namespace Soar.Core.Actions;

/// <summary>Shared dependencies for every action, so action constructors stay short.</summary>
public sealed record ActionServices(
    IOptionsMonitor<SoarOptions> Options,
    IIdempotencyStore Idempotency,
    IAuditSink Audit,
    TimeProvider Time,
    BuildInfo Build,
    ILoggerFactory Loggers);

/// <summary>
/// Runs the steps every action shares, in this order (DESIGN.md 11.3):
/// <list type="number">
/// <item>Kill switch (<c>Soar:Mode=Off</c>) and per-action switch.</item>
/// <item>Idempotency lookup: a repeat returns the stored result and does nothing.</item>
/// <item>Guards: protected identity or device, allowlist, target format. Fail closed.</item>
/// <item>Approval: an approval-gated action never runs without a named approver.</item>
/// <item>DryRun short-circuit: no API call.</item>
/// <item><see cref="ExecuteCoreAsync"/>, then one audit row.</item>
/// </list>
/// Incident comments and tags are written once per orchestration, not per action (see <c>IncidentWorkflow</c>).
/// </summary>
public abstract class ResponseActionBase : IResponseAction
{
    private readonly ActionServices _services;

    protected ResponseActionBase(ActionServices services)
    {
        ArgumentNullException.ThrowIfNull(services);
        _services = services;
        Logger = services.Loggers.CreateLogger(GetType());
    }

    public abstract string Name { get; }
    public abstract ActionMode DefaultMode { get; }
    public abstract TargetKind TargetKind { get; }

    protected ILogger Logger { get; }
    protected SoarOptions Options => _services.Options.CurrentValue;
    protected TimeProvider Time => _services.Time;

    public virtual ActionMode ModeFor(ActionRequest request) => DefaultMode;

    /// <summary>
    /// The part of the idempotency key that identifies the target. Override when one target can have
    /// several distinct actions of the same type (for example several inbox rules on one user).
    /// </summary>
    protected virtual string IdempotencyTarget(ActionRequest request) => request.TargetId;

    /// <summary>
    /// True for actions that change nothing in the tenant (Teams notifications), which also run in DryRun.
    /// </summary>
    protected virtual bool ExecutesInDryRun => false;

    public abstract Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);

    protected abstract Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Undo the action. The default says there's nothing to undo.</summary>
    protected virtual Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct) =>
        Task.FromResult(ActionResult.Skipped($"{Name} has no automated rollback."));

    public async Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var started = Stopwatch.GetTimestamp();
        var options = Options;
        var key = IdempotencyKey.Compute(request.IncidentArmId, Name, IdempotencyTarget(request));

        string decision;
        ActionResult result;
        try
        {
            (decision, result) = await RunPipelineAsync(request, options, key, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A guard or lookup threw outside the action itself. Record it rather than lose the audit row.
            Logger.LogError(ex, "{Action} pipeline failed on {Target}", Name, request.TargetId);
            (decision, result) = ("error", ActionResult.Failed($"{Name} failed before running: {ex.Message}", ex.GetType().Name));
        }

        await WriteAuditAsync(request.IncidentArmId, request.Playbook, Name, request.TargetId, options.Mode, decision,
            request.ApprovedBy, result, request.CorrelationId, key, started, ct).ConfigureAwait(false);

        return result;
    }

    private async Task<(string Decision, ActionResult Result)> RunPipelineAsync(
        ActionRequest request, SoarOptions options, string key, CancellationToken ct)
    {
        if (options.Mode == SoarMode.Off)
        {
            return ("disabled", ActionResult.Disabled("SOAR mode is Off."));
        }

        if (!options.IsActionEnabled(Name))
        {
            return ("disabled", ActionResult.Disabled($"Action {Name} is switched off."));
        }

        ActionResult? previous;
        try
        {
            previous = await _services.Idempotency.GetAsync(key, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Without the record we can't tell whether this already ran, so don't run it again blind.
            Logger.LogError(ex, "Idempotency lookup failed for {Action} on {Target}", Name, request.TargetId);
            return ("error", ActionResult.Failed($"{Name} not run: the idempotency check failed ({ex.GetType().Name}).", "idempotency-error"));
        }

        if (previous is not null)
        {
            return ("duplicate", previous with
            {
                Status = ActionStatus.Duplicate,
                Message = $"Already done: {previous.Message}",
            });
        }

        var guard = await CheckGuardsAsync(request, ct).ConfigureAwait(false);
        if (!guard.Allowed)
        {
            Logger.LogWarning("Guard refused {Action} on {Target}: {Code} {Reason}", Name, request.TargetId, guard.Code, guard.Reason);
            return ($"skip:{guard.Code}", ActionResult.Skipped(guard.Reason ?? "Refused by guard.", guard.Code));
        }

        if (options.Mode != SoarMode.DryRun
            && ModePolicy.RequiresApprover(options.Mode, ModeFor(request))
            && string.IsNullOrWhiteSpace(request.ApprovedBy))
        {
            return ($"skip:{GuardCodes.ApprovalRequired}",
                ActionResult.Skipped($"{Name} needs an approval before it can run.", GuardCodes.ApprovalRequired));
        }

        if (options.Mode == SoarMode.DryRun && !ExecutesInDryRun)
        {
            return ("dry-run", ActionResult.DryRun($"DryRun: would have run {Name} on {request.TargetId}."));
        }

        ActionResult result;
        try
        {
            result = await ExecuteCoreAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogError(ex, "{Action} failed on {Target}", Name, request.TargetId);
            // A client-side timeout doesn't mean the API did nothing: the request may have been processed.
            var hint = ex.GetType().Name.Contains("Timeout", StringComparison.Ordinal)
                ? " The request timed out and may still have been processed; check before retrying."
                : "";
            result = ActionResult.Failed($"{Name} failed: {ex.Message}{hint}", ex.GetType().Name);
        }

        if (result.Status == ActionStatus.Succeeded)
        {
            try
            {
                await _services.Idempotency.SetAsync(key, result, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The action has happened; losing the record only risks a harmless repeat, so keep the result.
                Logger.LogError(ex, "Idempotency write failed for {Action} on {Target}", Name, request.TargetId);
            }
        }

        return ("execute", result);
    }

    public async Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        var started = Stopwatch.GetTimestamp();
        var options = Options;
        var rollbackName = Name + ":rollback";

        string decision;
        ActionResult result;
        if (options.Mode == SoarMode.Off)
        {
            (decision, result) = ("disabled", ActionResult.Disabled("SOAR mode is Off."));
        }
        else if (options.Mode == SoarMode.DryRun)
        {
            (decision, result) = ("dry-run", ActionResult.DryRun($"DryRun: would have rolled back {Name} on {record.TargetId}."));
        }
        else
        {
            decision = "execute";
            try
            {
                result = await RollbackCoreAsync(record, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Logger.LogError(ex, "Rollback of {Action} failed on {Target}", Name, record.TargetId);
                result = ActionResult.Failed($"Rollback of {Name} failed: {ex.Message}", ex.GetType().Name);
            }
        }

        var key = IdempotencyKey.Compute(record.IncidentArmId, rollbackName, record.TargetId);
        await WriteAuditAsync(record.IncidentArmId, "rollback", rollbackName, record.TargetId, options.Mode, decision,
            null, result, record.CorrelationId, key, started, ct).ConfigureAwait(false);
        return result;
    }

    private async Task WriteAuditAsync(
        string incidentArmId, string playbook, string action, string target, SoarMode mode, string decision,
        string? approvedBy, ActionResult result, string correlationId, string key, long started, CancellationToken ct)
    {
        var record = new AuditRecord(
            TimeGenerated: Time.GetUtcNow(),
            IncidentId: incidentArmId,
            Playbook: playbook,
            Action: action,
            Target: target,
            Mode: mode.ToString(),
            Decision: decision,
            ApprovedBy: approvedBy,
            Result: result.Status.ToString(),
            ErrorCode: result.ErrorCode,
            CorrelationId: correlationId,
            IdempotencyKey: key,
            DurationMs: (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            GitSha: _services.Build.GitSha);

        try
        {
            await _services.Audit.WriteAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The action has already happened (or been refused); losing the row must not hide that result.
            // App Insights still has this log line with the correlation ID.
            Logger.LogError(ex, "Audit write failed for {Action} on {Target} ({CorrelationId})", action, target, correlationId);
        }
    }
}
