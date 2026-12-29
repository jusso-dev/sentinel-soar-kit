using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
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
    ILoggerFactory Loggers,
    IActionHistory History);

/// <summary>
/// Runs the steps every action shares, in this order (DESIGN.md 11.3):
/// <list type="number">
/// <item>Kill switch (<c>Soar:Mode=Off</c>) and per-action switch. A JSON playbook's own mode can only make the mode stricter.</item>
/// <item>Idempotency lookup: a repeat returns the stored result and does nothing.</item>
/// <item>Guards: protected identity or device, allowlist, target format. Fail closed.</item>
/// <item>Approval: an approval-gated action never runs without a named approver.</item>
/// <item>DryRun short-circuit: no API call.</item>
/// <item>Claim: of two runs that reach the same action on the same target at once, one runs it.</item>
/// <item><see cref="ExecuteCoreAsync"/>, then one audit row.</item>
/// </list>
/// Incident comments and tags are written once per orchestration, not per action (see <c>IncidentWorkflow</c>).
/// </summary>
public abstract class ResponseActionBase : IResponseAction
{
    /// <summary>
    /// For actions that act once and leave nothing behind: revoking sessions, a scan, an evidence package. Long enough
    /// that a burst of alerts does it once.
    /// </summary>
    protected static readonly TimeSpan DoneForNow = TimeSpan.FromHours(4);

    /// <summary>
    /// For actions that change a state somebody can change back by hand, outside the kit. A day later, a new alert is
    /// worth acting on, or asking about, again.
    /// </summary>
    protected static readonly TimeSpan DoneForToday = TimeSpan.FromHours(24);

    /// <summary>How long a run may hold an action. An activity can't run for longer than this.</summary>
    private static readonly TimeSpan ClaimFor = TimeSpan.FromMinutes(10);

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
    protected IIdempotencyStore Idempotency => _services.Idempotency;

    public virtual TimeSpan? DoneFor => null;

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

    /// <summary>Override with <c>true</c> when <see cref="RollbackCoreAsync"/> is implemented.</summary>
    public virtual bool CanUndo => false;

    /// <summary>
    /// Override with <c>true</c> when undoing something that never happened changes nothing. When the API's answer gets lost and
    /// the kit can't find out, undo then still lists it.
    /// </summary>
    protected virtual bool UndoIsHarmless => false;

    /// <summary>
    /// Looks before the action is asked for: a result when there's nothing to do, such as an account somebody disabled already.
    /// Only what comes after this look can be this run's own work.
    /// </summary>
    protected virtual Task<ActionResult?> LookFirstAsync(ActionRequest request, CancellationToken ct) => Task.FromResult<ActionResult?>(null);

    /// <summary>Override with <c>true</c> when <see cref="FindOwnWorkAsync"/> is implemented.</summary>
    protected virtual bool CanFindOwnWork => false;

    /// <summary>
    /// What this same run already did to the target, or null. Asked when the app stopped in the middle of the action, and when
    /// the answer to it got lost: Microsoft may have carried it out either way. Without this it would be called failed, or
    /// "already set", and undo wouldn't know about it.
    /// </summary>
    protected virtual Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) => Task.FromResult<ActionResult?>(null);

    public abstract Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);

    protected abstract Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Undo the action. The default says there's nothing to undo.</summary>
    protected virtual Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct) =>
        Task.FromResult(ActionResult.Skipped($"{Name} has no automated rollback."));

    public string KeyFor(ActionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return IdempotencyKey.Compute(request.IncidentArmId, Name, IdempotencyTarget(request));
    }

    public async Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var started = Stopwatch.GetTimestamp();
        var options = Options;
        var mode = ModePolicy.Cap(options.Mode, request.ModeCap);
        var key = KeyFor(request);

        string decision;
        ActionResult result;
        try
        {
            (decision, result) = await RunPipelineAsync(request, options, mode, key, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A guard or lookup threw outside the action itself. Record it rather than lose the audit row.
            Logger.LogError(ex, "{Action} pipeline failed on {Target}", Name, request.TargetId);
            (decision, result) = ("error", ActionResult.Failed($"{Name} failed before running: {ex.Message}", ex.GetType().Name));
        }

        await WriteAuditAsync(request.IncidentArmId, request.Playbook, Name, request.TargetId, mode, decision,
            request.ApprovedBy, result, request.CorrelationId, key, started, ct).ConfigureAwait(false);

        return result;
    }

    private async Task<(string Decision, ActionResult Result)> RunPipelineAsync(
        ActionRequest request, SoarOptions options, SoarMode mode, string key, CancellationToken ct)
    {
        if (mode == SoarMode.Off)
        {
            return ("disabled", ActionResult.Disabled("SOAR mode is Off."));
        }

        if (!options.IsActionEnabled(Name))
        {
            return ("disabled", ActionResult.Disabled($"Action {Name} is switched off."));
        }

        try
        {
            if (await PreviousAsync(key, request, ct).ConfigureAwait(false) is { } previous)
            {
                return (previous.Status == ActionStatus.Duplicate ? "duplicate" : "execute", previous);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return CantCheck(ex, request);
        }

        var guard = await CheckGuardsAsync(request, ct).ConfigureAwait(false);
        if (!guard.Allowed)
        {
            Logger.LogWarning("Guard refused {Action} on {Target}: {Code} {Reason}", Name, request.TargetId, guard.Code, guard.Reason);
            return ($"skip:{guard.Code}", ActionResult.Skipped(guard.Reason ?? "Refused by guard.", guard.Code));
        }

        if (mode != SoarMode.DryRun
            && ModePolicy.RequiresApprover(mode, ModeFor(request))
            && string.IsNullOrWhiteSpace(request.ApprovedBy))
        {
            return ($"skip:{GuardCodes.ApprovalRequired}",
                ActionResult.Skipped($"{Name} needs an approval before it can run.", GuardCodes.ApprovalRequired));
        }

        if (mode == SoarMode.DryRun && !ExecutesInDryRun)
        {
            return ("dry-run", ActionResult.DryRun($"DryRun: would have run {Name} on {request.TargetId}."));
        }

        try
        {
            var now = Time.GetUtcNow();
            if (!await _services.Idempotency.TryClaimAsync(key, request.CorrelationId, now, now + ClaimFor, ct).ConfigureAwait(false))
            {
                return ($"skip:{GuardCodes.AlreadyPending}", ActionResult.Skipped("Another run is doing this right now.", GuardCodes.AlreadyPending));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return CantCheck(ex, request);
        }

        try
        {
            try
            {
                // The run that had it may have finished between the first look and the claim.
                if (await PreviousAsync(key, request, ct).ConfigureAwait(false) is { } previous)
                {
                    return (previous.Status == ActionStatus.Duplicate ? "duplicate" : "execute", previous);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return CantCheck(ex, request);
            }

            await NoteReliedOnAsync(request, ct).ConfigureAwait(false);
            var result = await RunClaimedAsync(request, key, ct).ConfigureAwait(false);
            return ("execute", result);
        }
        finally
        {
            await ReleaseAsync(key, request, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// What the notes of "somebody wants this" are filed under. Normally the target. An email is one message in many mailboxes, so
    /// each mailbox has its own note, and a consent is a new grant each time it's given, so it goes by who gave it and to which app.
    /// </summary>
    protected virtual IEnumerable<string> ReliedOnTargets(string targetId, IReadOnlyDictionary<string, string>? parameters) => [targetId];

    private string ReliedOnKey(string target) => IdempotencyKey.Compute("relied-on", Name, target);

    /// <summary>As many incidents as a note keeps. The newest are the ones that matter.</summary>
    private const int MaxNoted = 10;

    private static List<string> Noted(DoneAction? note) =>
        [.. (note?.Result.Message ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries)];

    /// <summary>
    /// Written whenever a run goes ahead, whatever comes of it: "already disabled" and "didn't work" want it contained as much as
    /// success does. The audit table says the same, but minutes later, and an undo can be approved in between.
    /// </summary>
    private async Task NoteReliedOnAsync(ActionRequest request, CancellationToken ct)
    {
        if (!CanUndo)
        {
            return;
        }

        var keys = ReliedOnTargets(request.TargetId, request.Parameters).Select(ReliedOnKey);
        await Parallel.ForEachAsync(keys, new ParallelOptions { MaxDegreeOfParallelism = NoteWrites, CancellationToken = ct }, async (key, token) =>
            await TryAsync(async () =>
            {
                var noted = Noted(await _services.Idempotency.GetAsync(key, token).ConfigureAwait(false));
                noted.RemoveAll(i => string.Equals(i, request.IncidentArmId, StringComparison.OrdinalIgnoreCase));
                noted.Add(request.IncidentArmId);
                var latest = new ActionResult(ActionStatus.Succeeded, string.Join('\n', noted.TakeLast(MaxNoted)), request.IncidentArmId);
                await _services.Idempotency.SetAsync(key, new DoneAction(latest, Time.GetUtcNow()), token).ConfigureAwait(false);
            }, request).ConfigureAwait(false)).ConfigureAwait(false);
    }

    private const int NoteWrites = 16;

    public async Task<IReadOnlyList<string>> ReliedOnByAsync(ActionRecord record, IReadOnlyCollection<string> alsoKnownAs, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(alsoKnownAs);
        var keys = alsoKnownAs.Append(record.TargetId).SelectMany(t => ReliedOnTargets(t, record.Parameters))
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(ReliedOnKey).ToList();
        var notes = new ConcurrentBag<DoneAction>();
        await Parallel.ForEachAsync(keys, new ParallelOptions { MaxDegreeOfParallelism = NoteWrites, CancellationToken = ct }, async (key, token) =>
        {
            if (await _services.Idempotency.GetAsync(key, token).ConfigureAwait(false) is { } note)
            {
                notes.Add(note);
            }
        }).ConfigureAwait(false);

        return [.. notes.OrderBy(n => n.At).SelectMany(Noted)
            .Where(i => !string.Equals(i, record.IncidentArmId, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    public async Task<bool> HasBegunAsync(ActionRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        return await PreviousAsync(KeyFor(request), request, ct).ConfigureAwait(false) is not null
            || await WasCutShortAsync(TryingKey(request), request, ct).ConfigureAwait(false);
    }

    /// <summary>Where a run notes that it's about to act, for actions that can tell afterwards whether they did.</summary>
    private string? TryingKey(ActionRequest request) =>
        CanFindOwnWork ? IdempotencyKey.Compute(request.IncidentArmId, Name + ":trying", IdempotencyTarget(request)) : null;

    /// <summary>
    /// The run, and what this step of it asks for. One run can have two steps with the same key that want different things, such
    /// as a selective and a full isolation. Only the first is sent, so the other isn't done.
    /// </summary>
    private static string StepOf(ActionRequest request) =>
        IdempotencyKey.Compute(request.CorrelationId, "step", string.Join('\n', (request.Parameters ?? new Dictionary<string, string>())
            .OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}={p.Value}")));

    /// <summary>
    /// What was done before, while that still counts. When the app stops right after an action, Durable runs the step again. That
    /// it's done is then this run's own result, with the audit row and the follow-up that go with it.
    /// </summary>
    private async Task<ActionResult?> PreviousAsync(string key, ActionRequest request, CancellationToken ct) =>
        await _services.Idempotency.GetAsync(key, ct).ConfigureAwait(false) is { } done && this.StillDone(done, Time.GetUtcNow())
            ? done.By == StepOf(request) ? done.Result
            : done.Result with { Status = ActionStatus.Duplicate, Message = $"Already done: {done.Result.Message}" }
            : null;

    private (string Decision, ActionResult Result) CantCheck(Exception ex, ActionRequest request)
    {
        // Without the record we can't tell whether this already ran, so don't run it again blind.
        Logger.LogError(ex, "Idempotency lookup failed for {Action} on {Target}", Name, request.TargetId);
        return ("error", ActionResult.Failed($"{Name} not run: the idempotency check failed ({ex.GetType().Name}).", "idempotency-error"));
    }

    private async Task ReleaseAsync(string key, ActionRequest request, CancellationToken ct)
    {
        try
        {
            await _services.Idempotency.ReleaseAsync(key, request.CorrelationId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // It runs out by itself.
            Logger.LogWarning(ex, "Releasing the claim on {Action} for {Target} failed", Name, request.TargetId);
        }
    }

    private async Task<ActionResult> RunClaimedAsync(ActionRequest request, string key, CancellationToken ct)
    {
        var trying = TryingKey(request);
        var (asked, unsure) = (false, false);
        ActionResult result;
        try
        {
            var done = await WasCutShortAsync(trying, request, ct).ConfigureAwait(false) ? await OwnWorkAsync(request, ct).ConfigureAwait(false) : null;
            done ??= await LookFirstAsync(request, ct).ConfigureAwait(false);
            if (done is null)
            {
                await NoteTryingAsync(trying, request, ct).ConfigureAwait(false);
                asked = true;
                done = await ExecuteCoreAsync(request, ct).ConfigureAwait(false);
            }

            result = done;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogError(ex, "{Action} failed on {Target}", Name, request.TargetId);
            // A client-side timeout doesn't mean the API did nothing: the request may have been processed.
            var hint = ex.GetType().Name.Contains("Timeout", StringComparison.Ordinal)
                ? " The request timed out and may still have been processed; check before retrying."
                : "";
            unsure = asked && CanUndo && UndoIsHarmless && ex is not IApiError { Refused: true };
            result = (asked && CanFindOwnWork ? await OwnWorkAsync(request, ct).ConfigureAwait(false) : null)
                ?? ActionResult.Failed($"{Name} failed: {ex.Message}{hint}", ex.GetType().Name);
        }

        // From here on it has happened or it hasn't, and either has to be written down even if the app is stopping.
        ct = CancellationToken.None;
        if (unsure && result.Status == ActionStatus.Failed)
        {
            var listed = await RecordForUndoAsync(request, result, key, ct, unsure: true).ConfigureAwait(false);
            // First, because a card cuts a long message short.
            result = result with { Message = $"It may have been done anyway{(listed ? ", so undo lists it" : "")}. {result.Message}" };
        }

        if (result.Status == ActionStatus.Succeeded)
        {
            // Undo first. Once it's on record as done, a run that was cut short here wouldn't come back to add this.
            if (CanUndo && !await RecordForUndoAsync(request, result, key, ct).ConfigureAwait(false))
            {
                result = result with { Message = $"{result.Message} This couldn't be noted for undo, so undo it by hand if it has to be." };
            }

            try
            {
                await _services.Idempotency.SetAsync(key, new DoneAction(result, Time.GetUtcNow()) { By = StepOf(request) }, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The action has happened; losing the record only risks a harmless repeat, so keep the result.
                Logger.LogError(ex, "Idempotency write failed for {Action} on {Target}", Name, request.TargetId);
            }
        }

        if (trying is not null)
        {
            await TryAsync(() => _services.Idempotency.RemoveAsync(trying, ct), request).ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>Whether this run was already doing this when the app stopped.</summary>
    private async Task<bool> WasCutShortAsync(string? trying, ActionRequest request, CancellationToken ct)
    {
        var before = false;
        if (trying is not null)
        {
            await TryAsync(async () => before = (await _services.Idempotency.GetAsync(trying, ct).ConfigureAwait(false))?.Result.ExternalId == request.CorrelationId, request).ConfigureAwait(false);
        }

        return before;
    }

    private async Task NoteTryingAsync(string? trying, ActionRequest request, CancellationToken ct)
    {
        if (trying is not null)
        {
            var note = new DoneAction(ActionResult.Succeeded("Being done.", request.CorrelationId), Time.GetUtcNow());
            await TryAsync(() => _services.Idempotency.SetAsync(trying, note, ct), request).ConfigureAwait(false);
        }
    }

    private async Task<ActionResult?> OwnWorkAsync(ActionRequest request, CancellationToken ct)
    {
        ActionResult? found = null;
        await TryAsync(async () => found = await FindOwnWorkAsync(request, ct).ConfigureAwait(false), request).ConfigureAwait(false);
        return found;
    }

    /// <summary>For what only helps: the action goes on without it.</summary>
    private async Task TryAsync(Func<Task> run, ActionRequest request)
    {
        try
        {
            await run().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogWarning(ex, "Couldn't check or note whether {Action} on {Target} was cut short", Name, request.TargetId);
        }
    }

    /// <summary>What to add to the undo list, given what this incident has there. Null when it's all there already.</summary>
    protected virtual ActionRecord? ToRecord(ActionRecord record, IReadOnlyList<ActionRecord> onRecord) => record;

    private async Task<bool> RecordForUndoAsync(ActionRequest request, ActionResult result, string key, CancellationToken ct, bool unsure = false)
    {
        try
        {
            var record = new ActionRecord(request.IncidentArmId, Name, request.TargetId, result.ExternalId,
                request.CorrelationId, request.Parameters, key, Time.GetUtcNow()) { Unsure = unsure };
            var onRecord = await _services.History.ListAsync(request.IncidentArmId, ct).ConfigureAwait(false);
            // What certainly happened before mustn't become doubtful because a repeat went wrong.
            if (!(unsure && onRecord.Any(r => r.Key == key && !r.Unsure)) && ToRecord(record, onRecord) is { } add)
            {
                await _services.History.AddAsync(add, ct).ConfigureAwait(false);
            }

            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The action has happened. Without this record it can still be undone by hand (docs/runbook.md).
            Logger.LogError(ex, "Undo record failed for {Action} on {Target}", Name, request.TargetId);
            return false;
        }
    }

    /// <summary>Whether this is still what the kit has on record as done. Undoing it, or doing it again, changes that.</summary>
    protected async Task<bool> IsOnRecordAsync(ActionRequest request, ActionResult submitted, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(submitted);
        return await Idempotency.GetAsync(KeyFor(request), ct).ConfigureAwait(false) is { } done
            && string.Equals(done.Result.ExternalId, submitted.ExternalId, StringComparison.Ordinal);
    }

    /// <summary>
    /// What an earlier look found, when that was that the action never happened. The app may have stopped before it could say
    /// so, or another run looked first. Null when it was undone, or done again since.
    /// </summary>
    protected async Task<ActionResult?> FoundNotAppliedAsync(ActionRequest request, ActionResult submitted, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(submitted);
        return await Idempotency.GetAsync(KeyFor(request), ct).ConfigureAwait(false) is null
            ? (await Idempotency.GetAsync(NotAppliedKey(request, submitted), ct).ConfigureAwait(false))?.Result
            : null;
    }

    private string NotAppliedKey(ActionRequest request, ActionResult submitted) =>
        IdempotencyKey.Compute(request.IncidentArmId, Name + ":not-applied", submitted.ExternalId ?? "");

    /// <summary>
    /// For an action the API accepted that then didn't happen. It isn't done, so a later run may do it, and there's nothing
    /// to undo.
    /// </summary>
    protected async Task<ActionResult> DidNotHappenAsync(ActionRequest request, ActionResult submitted, string message, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(submitted);
        var started = Stopwatch.GetTimestamp();
        var key = KeyFor(request);
        var result = ActionResult.Failed(message, GuardCodes.NotApplied);
        var record = new ActionRecord(request.IncidentArmId, Name, request.TargetId, null, request.CorrelationId, request.Parameters, key);

        // The record that it's done goes last. While it's there, a look that was cut short is simply done again. Without it, only
        // the note tells whoever looks again that this wasn't an undo.
        await TryClearAsync(() => Idempotency.SetAsync(NotAppliedKey(request, submitted), new DoneAction(result, Time.GetUtcNow()), ct)).ConfigureAwait(false);
        await WriteAuditAsync(request.IncidentArmId, request.Playbook, Name, request.TargetId, ModePolicy.Cap(Options.Mode, request.ModeCap), "confirm",
            request.ApprovedBy, result, request.CorrelationId, key, started, ct).ConfigureAwait(false);
        await TryClearAsync(() => _services.History.RemoveAsync(record, ct)).ConfigureAwait(false);
        await TryClearAsync(() => Idempotency.RemoveAsync(key, ct)).ConfigureAwait(false);
        return result;

        // It failed, whether or not that can be stored.
        async Task TryClearAsync(Func<Task> write)
        {
            try
            {
                await write().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Logger.LogError(ex, "Clearing the record of {Action} on {Target}, which didn't happen, failed", Name, request.TargetId);
            }
        }
    }

    /// <summary>For an undo the API accepted that then didn't happen: the action still stands, so it goes back on the list to undo.</summary>
    protected async Task<ActionResult> RollbackDidNotHappenAsync(ActionRecord record, string message, string? approvedBy, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        var started = Stopwatch.GetTimestamp();
        try
        {
            // Unless it was done again since: that record is the one to undo now.
            var key = InMemoryActionHistory.KeyOf(record);
            if (!(await _services.History.ListAsync(record.IncidentArmId, ct).ConfigureAwait(false)).Any(r => InMemoryActionHistory.KeyOf(r) == key))
            {
                await _services.History.AddAsync(record, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogError(ex, "Putting back the undo record of {Action} on {Target} failed", Name, record.TargetId);
        }

        var rollbackName = Name + ":rollback";
        var result = ActionResult.Failed(message, GuardCodes.NotApplied);
        await WriteAuditAsync(record.IncidentArmId, "rollback", rollbackName, record.TargetId, Options.Mode, "confirm", approvedBy, result,
            record.CorrelationId, IdempotencyKey.Compute(record.IncidentArmId, rollbackName, record.TargetId), started, ct).ConfigureAwait(false);
        return result;
    }

    /// <summary>
    /// Asked when undoing went wrong: the answer may have got lost after it was done, or there may be nothing left to undo. Null
    /// when it still stands. Without this the undo would be called failed, and offered again each time.
    /// </summary>
    protected virtual Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct) => Task.FromResult<ActionResult?>(null);

    private async Task<ActionResult?> FindRollbackSafelyAsync(ActionRecord record, CancellationToken ct)
    {
        try
        {
            return await FindRollbackAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogWarning(ex, "Couldn't check whether {Action} on {Target} was undone", Name, record.TargetId);
            return null;
        }
    }

    /// <summary>Only what was lifted: other mailboxes of the same message keep their notes.</summary>
    private async Task TryForgetReliedOnAsync(ActionRecord record)
    {
        foreach (var target in ReliedOnTargets(record.TargetId, record.Parameters))
        {
            try
            {
                await _services.Idempotency.RemoveAsync(ReliedOnKey(target), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Logger.LogWarning(ex, "Clearing who relies on {Action} on {Target} failed", Name, record.TargetId);
            }
        }
    }

    private async Task ForgetAsync(ActionRecord record, CancellationToken ct)
    {
        try
        {
            // This one first. If only one goes, it's better to be offered an undo again than to have the action refused as already done.
            if (record.Key is { } key)
            {
                await _services.Idempotency.RemoveAsync(key, ct).ConfigureAwait(false);
            }

            await _services.History.RemoveAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogError(ex, "Clearing the record of {Action} on {Target} failed", Name, record.TargetId);
        }
    }

    public async Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct, string? approvedBy = null)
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
                result = await FindRollbackSafelyAsync(record, ct).ConfigureAwait(false)
                    ?? ActionResult.Failed($"Rollback of {Name} failed: {ex.Message}", ex.GetType().Name);
            }

            // It's been put back, and that has to be written down even if the app is stopping.
            ct = CancellationToken.None;
            if (result.Status == ActionStatus.Succeeded)
            {
                await ForgetAsync(record, ct).ConfigureAwait(false);
                // Lifted, so nobody's containment is left. Whoever approved this was told about the others.
                await TryForgetReliedOnAsync(record).ConfigureAwait(false);
            }
        }

        var key = IdempotencyKey.Compute(record.IncidentArmId, rollbackName, record.TargetId);
        await WriteAuditAsync(record.IncidentArmId, "rollback", rollbackName, record.TargetId, options.Mode, decision,
            approvedBy, result, record.CorrelationId, key, started, ct).ConfigureAwait(false);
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
