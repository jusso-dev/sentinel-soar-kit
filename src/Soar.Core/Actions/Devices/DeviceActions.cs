using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Devices;

/// <summary>
/// Base for Defender for Endpoint machine actions: runs the protected device guard, and skips when the
/// same action is already pending on the device so we don't stack on AIR or attack disruption.
/// </summary>
public abstract class DeviceActionBase(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : ResponseActionBase(services)
{
    public override TargetKind TargetKind => TargetKind.Device;

    protected IDefenderClient Defender { get; } = defender;

    /// <summary>The MDE machine action type, used for the pending-action check.</summary>
    protected abstract string MachineActionType { get; }

    /// <summary>
    /// Skip when the same action type is already pending on the device. Off for actions a device can have
    /// several of at once (one per file).
    /// </summary>
    protected virtual bool OnePerDevice => true;

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        guard.CheckAsync(request.TargetId, ct);

    protected sealed override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        if (OnePerDevice && await Defender.HasPendingMachineActionAsync(request.TargetId, MachineActionType, ct).ConfigureAwait(false))
        {
            return ActionResult.Skipped($"A {MachineActionType} action is already pending on this device.", GuardCodes.AlreadyPending);
        }

        var action = await RunMachineActionAsync(request, Comment(request), ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"{MachineActionType} submitted (status {action.Status}).", action.Id);
    }

    protected override bool CanFindOwnWork => true;

    // The comment names this run, so it can't be somebody else's.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        await Defender.FindMachineActionAsync(request.TargetId, MachineActionType, RunMark(request), Time.GetUtcNow() - TimeSpan.FromHours(1), ct).ConfigureAwait(false) is { } action
            ? ActionResult.Succeeded($"{MachineActionType} submitted (status {action.Status}).", action.Id)
            : null;

    /// <summary>What became of an action Defender accepted (<see cref="IConfirmableAction"/>).</summary>
    public async Task<ActionResult?> ConfirmAsync(ActionRequest request, ActionResult submitted, CancellationToken ct) =>
        await IsOnRecordAsync(request, submitted, ct).ConfigureAwait(false)
            ? await ConfirmAsync(MachineActionType, submitted, message => DidNotHappenAsync(request, message, ct), ct).ConfigureAwait(false)
            : ActionResult.Skipped("Undone or done again since, so this one no longer counts.", GuardCodes.Superseded);

    public Task<ActionResult?> ConfirmRollbackAsync(ActionRecord record, ActionResult submitted, string? approvedBy, CancellationToken ct) =>
        ConfirmAsync($"undoing {MachineActionType}", submitted, message => RollbackDidNotHappenAsync(record, message, approvedBy, ct), ct);

    private async Task<ActionResult?> ConfirmAsync(string what, ActionResult submitted, Func<string, Task<ActionResult>> didNotHappen, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(submitted);
        if (string.IsNullOrWhiteSpace(submitted.ExternalId)
            || await Defender.GetMachineActionAsync(submitted.ExternalId, ct).ConfigureAwait(false) is not { } action)
        {
            return null;
        }

        if (string.Equals(action.Status, MachineActionStatuses.Succeeded, StringComparison.OrdinalIgnoreCase))
        {
            return ActionResult.Succeeded($"{char.ToUpperInvariant(what[0])}{what[1..]} confirmed by Defender.", action.Id);
        }

        return DidNotHappen(action)
            ? await didNotHappen($"Defender accepted {what}, but it ended as {action.Status}.").ConfigureAwait(false)
            : null;
    }

    protected abstract Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct);

    protected static string Comment(ActionRequest request) =>
        $"SOAR {request.Playbook}: {request.Reason} (incident {IncidentName(request.IncidentArmId)}, {RunMark(request)})"
        + (string.IsNullOrWhiteSpace(request.ApprovedBy) ? "" : $", approved by {request.ApprovedBy}");

    /// <summary>The part of the comment that tells this run's action from any other, one for each file.</summary>
    private static string RunMark(ActionRequest request) =>
        $"correlation {request.CorrelationId}" + (request.GetParameter(QuarantineFileAction.Sha1Parameter) is { } file ? $", file {file}" : "");

    protected static string RollbackMark(ActionRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return $"correlation {record.CorrelationId}";
    }

    /// <summary>
    /// Defender refuses a second release while the first is under way, so that one is looked for. It can also refuse while the
    /// device, being off, hasn't started on the action itself. That one is called off, or it would happen when the device is back.
    /// </summary>
    protected async Task<ActionResult?> FindRollbackAsync(ActionRecord record, string rollbackType, Func<MachineActionResult, ActionResult> submitted, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(submitted);
        if (!EntityValidator.IsMachineId(record.TargetId))
        {
            return null;
        }

        var own = await Defender.FindMachineActionAsync(record.TargetId, rollbackType, RollbackMark(record), Time.GetUtcNow() - TimeSpan.FromHours(1), ct).ConfigureAwait(false);
        if (own is not null && !DidNotHappen(own))
        {
            return submitted(own);
        }

        if (string.IsNullOrWhiteSpace(record.ExternalId) || await Defender.GetMachineActionAsync(record.ExternalId, ct).ConfigureAwait(false) is not { } action)
        {
            return null;
        }

        if (string.Equals(action.Status, MachineActionStatuses.Pending, StringComparison.OrdinalIgnoreCase))
        {
            action = await Defender.CancelMachineActionAsync(record.ExternalId, $"SOAR undo ({RollbackMark(record)})", ct).ConfigureAwait(false);
        }

        return DidNotHappen(action)
            ? ActionResult.Succeeded($"Nothing to reverse on the device: {MachineActionType} ended as {action.Status} before it took effect.")
            : null;
    }

    private static bool DidNotHappen(MachineActionResult action) => MachineActionStatuses.DidNotHappen.Contains(action.Status, StringComparer.OrdinalIgnoreCase);

    private static string IncidentName(string? armId)
    {
        if (string.IsNullOrEmpty(armId))
        {
            return "";
        }

        var trimmed = armId.TrimEnd('/');
        return trimmed[(trimmed.LastIndexOf('/') + 1)..];
    }
}

/// <summary>
/// Isolate a device. Always approval-gated. Parameter <c>isolationType</c>: <c>Full</c> (default) or
/// <c>Selective</c>. Rollback releases it.
/// </summary>
public sealed class IsolateDeviceAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender), IConfirmableAction
{
    public const string IsolationTypeParameter = "isolationType";

    public override string Name => ActionNames.IsolateDevice;
    public override TimeSpan? DoneFor => DoneForToday;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;
    protected override string MachineActionType => MachineActionTypes.Isolate;

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct)
    {
        var type = string.Equals(request.GetParameter(IsolationTypeParameter), nameof(IsolationType.Selective), StringComparison.OrdinalIgnoreCase)
            ? IsolationType.Selective
            : IsolationType.Full;
        return Defender.IsolateAsync(request.TargetId, type, comment, ct);
    }

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (!EntityValidator.IsMachineId(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid Defender machine ID.", GuardCodes.InvalidTarget);
        }

        return Released(await Defender.UnisolateAsync(record.TargetId, $"SOAR release ({RollbackMark(record)})", ct).ConfigureAwait(false));
    }

    protected override Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct) =>
        FindRollbackAsync(record, MachineActionTypes.Unisolate, Released, ct);

    private static ActionResult Released(MachineActionResult action) =>
        ActionResult.Succeeded($"Release from isolation submitted (status {action.Status}).", action.Id);
}

/// <summary>Quick antivirus scan. Auto.</summary>
public sealed class RunAvScanAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender)
{
    public override string Name => ActionNames.RunAvScan;
    public override TimeSpan? DoneFor => DoneForNow;
    public override ActionMode DefaultMode => ActionMode.Auto;
    protected override string MachineActionType => MachineActionTypes.RunAntiVirusScan;

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct) =>
        Defender.RunAntiVirusScanAsync(request.TargetId, comment, ct);
}

/// <summary>Collect an investigation package. Auto. Read-only on the device, so no rollback.</summary>
public sealed class CollectPackageAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender)
{
    public override string Name => ActionNames.CollectPackage;
    public override TimeSpan? DoneFor => DoneForNow;
    public override ActionMode DefaultMode => ActionMode.Auto;
    protected override string MachineActionType => MachineActionTypes.CollectInvestigationPackage;

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct) =>
        Defender.CollectInvestigationPackageAsync(request.TargetId, comment, ct);
}

/// <summary>
/// Restrict app execution: only Microsoft-signed files run until it's lifted. Softer than isolation, because the
/// device keeps its network. Always approval-gated. Rollback removes the restriction. Machine.RestrictExecution.
/// </summary>
public sealed class RestrictAppExecutionAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender), IConfirmableAction
{
    public override string Name => ActionNames.RestrictAppExecution;
    public override TimeSpan? DoneFor => DoneForToday;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;
    protected override string MachineActionType => MachineActionTypes.RestrictCodeExecution;

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct) =>
        Defender.RestrictCodeExecutionAsync(request.TargetId, comment, ct);

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (!EntityValidator.IsMachineId(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid Defender machine ID.", GuardCodes.InvalidTarget);
        }

        return Lifted(await Defender.UnrestrictCodeExecutionAsync(record.TargetId, $"SOAR lift app restriction ({RollbackMark(record)})", ct).ConfigureAwait(false));
    }

    protected override Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct) =>
        FindRollbackAsync(record, MachineActionTypes.UnrestrictCodeExecution, Lifted, ct);

    private static ActionResult Lifted(MachineActionResult action) =>
        ActionResult.Succeeded($"Removal of the app restriction submitted (status {action.Status}).", action.Id);
}

/// <summary>
/// Stop a file on a device and quarantine it. Target is the device; parameter <c>sha1</c> is the file. Always
/// approval-gated, and refused for a hash on the client's allowlist. Restoring a file is a manual step in the
/// Defender portal, so there's no rollback. Machine.StopAndQuarantine.
/// </summary>
public sealed class QuarantineFileAction(ActionServices services, ProtectedDeviceGuard guard, AllowlistGuard allowlist, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender), IConfirmableAction
{
    public const string Sha1Parameter = "sha1";

    public override string Name => ActionNames.QuarantineFile;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;
    protected override string MachineActionType => MachineActionTypes.StopAndQuarantineFile;
    protected override bool OnePerDevice => false;

    protected override string IdempotencyTarget(ActionRequest request) => $"{request.TargetId}|{request.GetParameter(Sha1Parameter)}";

    public override async Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct)
    {
        var sha1 = request.GetParameter(Sha1Parameter);
        if (!EntityValidator.IsSha1(sha1))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Missing or invalid file SHA-1.");
        }

        var allowed = allowlist.Check(IndicatorType.FileSha1, sha1!);
        return allowed.Allowed ? await base.CheckGuardsAsync(request, ct).ConfigureAwait(false) : allowed;
    }

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct) =>
        Defender.StopAndQuarantineFileAsync(request.TargetId, request.GetParameter(Sha1Parameter)!, comment, ct);
}
