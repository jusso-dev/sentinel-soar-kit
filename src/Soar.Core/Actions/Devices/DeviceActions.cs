using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;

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

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        guard.CheckAsync(request.TargetId, ct);

    protected sealed override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        if (await Defender.HasPendingMachineActionAsync(request.TargetId, MachineActionType, ct).ConfigureAwait(false))
        {
            return ActionResult.Skipped($"A {MachineActionType} action is already pending on this device.", GuardCodes.AlreadyPending);
        }

        var action = await RunMachineActionAsync(request, Comment(request), ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"{MachineActionType} submitted (status {action.Status}).", action.Id);
    }

    protected abstract Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct);

    protected static string Comment(ActionRequest request) =>
        $"SOAR {request.Playbook}: {request.Reason} (incident {IncidentName(request.IncidentArmId)}, correlation {request.CorrelationId})"
        + (request.ApprovedBy is null ? "" : $", approved by {request.ApprovedBy}");

    private static string IncidentName(string armId) => armId[(armId.LastIndexOf('/') + 1)..];
}

/// <summary>
/// Isolate a device. Always approval-gated. Parameter <c>isolationType</c>: <c>Full</c> (default) or
/// <c>Selective</c>. Rollback releases it.
/// </summary>
public sealed class IsolateDeviceAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender)
{
    public const string IsolationTypeParameter = "isolationType";

    public override string Name => ActionNames.IsolateDevice;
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
        var action = await Defender.UnisolateAsync(record.TargetId, $"SOAR release (correlation {record.CorrelationId})", ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Release from isolation submitted (status {action.Status}).", action.Id);
    }
}

/// <summary>Quick antivirus scan. Auto.</summary>
public sealed class RunAvScanAction(ActionServices services, ProtectedDeviceGuard guard, IDefenderClient defender)
    : DeviceActionBase(services, guard, defender)
{
    public override string Name => ActionNames.RunAvScan;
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
    public override ActionMode DefaultMode => ActionMode.Auto;
    protected override string MachineActionType => MachineActionTypes.CollectInvestigationPackage;

    protected override Task<MachineActionResult> RunMachineActionAsync(ActionRequest request, string comment, CancellationToken ct) =>
        Defender.CollectInvestigationPackageAsync(request.TargetId, comment, ct);
}
