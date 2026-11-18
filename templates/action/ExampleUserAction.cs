// STARTER TEMPLATE, not compiled. Copy to src/Soar.Core/Actions/<Area>/<Name>Action.cs, then rename every Example*/example-* name.
// Guide: docs/extending.md.
using Soar.Core.Abstractions;
using Soar.Core.Actions.Users;
using Soar.Core.Guards;
using Soar.Core.Model;

namespace Soar.Core.Actions.Examples;

/// <summary>
/// One response action. The base class already runs, in order: kill switch and per-action switch, idempotency,
/// guards (UserActionBase supplies the protected identity guard), approval, DryRun, then this method, then one audit
/// row. Only write the API call here. Use DeviceActionBase for a device, or ResponseActionBase and your own
/// CheckGuardsAsync for anything else.
/// </summary>
public sealed class ExampleUserAction(ActionServices services, ProtectedIdentityGuard guard, IIdentityResponseClient identity)
    : UserActionBase(services, guard)
{
    public override string Name => ActionNames.ExampleUserAction;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        // Replace with the real call. request.TargetId is the user (object ID or UPN, already validated);
        // request.Parameters carries anything the plan added.
        await identity.RevokeSignInSessionsAsync(request.TargetId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Example action done.");
    }

    // Optional: undo, if the API allows it. Without this the base class reports "no automated rollback".
    // protected override Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct) => ...
}
