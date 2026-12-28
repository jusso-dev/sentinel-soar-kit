using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Users;

/// <summary>Base for user actions: every one runs the protected identity guard.</summary>
public abstract class UserActionBase(ActionServices services, ProtectedIdentityGuard guard) : ResponseActionBase(services)
{
    public override TargetKind TargetKind => TargetKind.User;

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        guard.CheckAsync(request.TargetId, ct);
}

/// <summary>Graph <c>POST /users/{id}/revokeSignInSessions</c> (DESIGN.md 6.2). No rollback: the user signs in again.</summary>
public sealed class RevokeSessionsAction(ActionServices services, ProtectedIdentityGuard guard, IIdentityResponseClient identity)
    : UserActionBase(services, guard)
{
    public override string Name => ActionNames.RevokeSessions;
    public override TimeSpan? DoneFor => DoneForNow;
    public override ActionMode DefaultMode => ActionMode.Auto;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        await identity.RevokeSignInSessionsAsync(request.TargetId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Sign-in sessions revoked. Revocation can take a few minutes to apply.");
    }
}

/// <summary>Graph <c>PATCH /users/{id}</c> with <c>accountEnabled: false</c>. Always approval-gated.</summary>
public sealed class DisableUserAction(ActionServices services, ProtectedIdentityGuard guard, IIdentityResponseClient identity, IUserDirectory directory)
    : UserActionBase(services, guard)
{
    public override string Name => ActionNames.DisableUser;
    public override TimeSpan? DoneFor => DoneForToday;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;

    // Somebody who left has a disabled account already. Recording that as the kit's work would let undo switch it on.
    protected override async Task<ActionResult?> LookFirstAsync(ActionRequest request, CancellationToken ct) =>
        await directory.GetUserAsync(request.TargetId, ct).ConfigureAwait(false) is { AccountEnabled: false }
            ? ActionResult.Skipped("The account was already disabled, so it was left alone.", GuardCodes.AlreadySet)
            : null;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        await identity.SetAccountEnabledAsync(request.TargetId, enabled: false, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Account disabled.");
    }

    protected override bool CanFindOwnWork => true;

    // It was enabled when this run looked, just before it asked: LookFirstAsync.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        await directory.GetUserAsync(request.TargetId, ct).ConfigureAwait(false) is { AccountEnabled: false } ? ActionResult.Succeeded("Account disabled.") : null;

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (!EntityValidator.IsUserTarget(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid user target.", GuardCodes.InvalidTarget);
        }

        await identity.SetAccountEnabledAsync(record.TargetId, enabled: true, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Account re-enabled.");
    }

    protected override async Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct) =>
        EntityValidator.IsUserTarget(record.TargetId) && await directory.GetUserAsync(record.TargetId, ct).ConfigureAwait(false) is { AccountEnabled: true }
            ? ActionResult.Succeeded("Account re-enabled.")
            : null;
}

/// <summary>
/// Graph <c>POST /identityProtection/riskyUsers/confirmCompromised</c>. Drives the client's risk-based
/// Conditional Access. Needs Entra ID P2. Rollback dismisses the risk.
/// </summary>
public sealed class ConfirmCompromisedAction(
    ActionServices services,
    ProtectedIdentityGuard guard,
    IIdentityResponseClient identity,
    IUserDirectory directory) : UserActionBase(services, guard)
{
    public override string Name => ActionNames.ConfirmCompromised;
    public override TimeSpan? DoneFor => DoneForToday;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.Auto;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var userId = await ResolveObjectIdAsync(request.TargetId, ct).ConfigureAwait(false);
        if (userId is null)
        {
            return ActionResult.Skipped("User not found.", GuardCodes.NotFound);
        }

        await identity.ConfirmCompromisedAsync(userId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("User confirmed compromised in ID Protection.", userId);
    }

    // An administrator may have confirmed it. Recording that as the kit's work would let undo dismiss their verdict.
    protected override async Task<ActionResult?> LookFirstAsync(ActionRequest request, CancellationToken ct) =>
        await ConfirmedIdAsync(request, ct).ConfigureAwait(false) is null ? null
            : ActionResult.Skipped("The user was already confirmed compromised, so that was left as it is.", GuardCodes.AlreadySet);

    protected override bool CanFindOwnWork => true;

    // It wasn't when this run looked, just before it asked.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        await ConfirmedIdAsync(request, ct).ConfigureAwait(false) is { } userId
            ? ActionResult.Succeeded("User confirmed compromised in ID Protection.", userId) : null;

    private async Task<string?> ConfirmedIdAsync(ActionRequest request, CancellationToken ct) =>
        await ResolveObjectIdAsync(request.TargetId, ct).ConfigureAwait(false) is { } userId
        && await identity.IsConfirmedCompromisedAsync(userId, ct).ConfigureAwait(false) ? userId : null;

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        string? userId;
        if (EntityValidator.IsGuid(record.ExternalId))
        {
            userId = record.ExternalId;
        }
        else if (!EntityValidator.IsUserTarget(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid user target.", GuardCodes.InvalidTarget);
        }
        else
        {
            userId = await ResolveObjectIdAsync(record.TargetId, ct).ConfigureAwait(false);
        }

        if (userId is null)
        {
            return ActionResult.Skipped("User not found.", GuardCodes.NotFound);
        }

        await identity.DismissRiskAsync(userId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("User risk dismissed.");
    }

    // riskyUsers takes object IDs only, not UPNs.
    private async Task<string?> ResolveObjectIdAsync(string target, CancellationToken ct) =>
        EntityValidator.IsGuid(target) ? target : (await directory.GetUserAsync(target, ct).ConfigureAwait(false))?.Id;
}

/// <summary>
/// Require a password change at next sign-in (DESIGN.md 7.1 step 6, for clients without risk-based
/// Conditional Access). Graph PATCH passwordProfile; least-privileged app permission
/// User-PasswordProfile.ReadWrite.All. Always approval-gated. Rollback clears the flag.
/// </summary>
public sealed class ForcePasswordChangeAction(ActionServices services, ProtectedIdentityGuard guard, IIdentityResponseClient identity)
    : UserActionBase(services, guard)
{
    public override string Name => ActionNames.ForcePasswordChange;
    public override TimeSpan? DoneFor => DoneForToday;
    public override bool CanUndo => true;

    // It only clears the request for a new password.
    protected override bool UndoIsHarmless => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        await identity.SetForceChangePasswordAsync(request.TargetId, force: true, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Password change required at next sign-in.");
    }

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (!EntityValidator.IsUserTarget(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid user target.", GuardCodes.InvalidTarget);
        }

        await identity.SetForceChangePasswordAsync(record.TargetId, force: false, ct).ConfigureAwait(false);
        return ActionResult.Succeeded("Password change requirement cleared.");
    }
}
