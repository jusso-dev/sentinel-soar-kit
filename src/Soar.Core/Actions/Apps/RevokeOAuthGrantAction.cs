using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Apps;

/// <summary>
/// Deletes one user's delegated permission grant (DESIGN.md 7.9). Target is the grant ID; parameters
/// <c>principalId</c> (the user, checked by the protected identity guard), <c>clientId</c>,
/// <c>resourceId</c> and <c>scope</c> (kept for rollback). Always approval-gated. Tenant-wide
/// (AllPrincipals) grants are refused: those stay manual. Graph DelegatedPermissionGrant.ReadWrite.All.
/// Existing tokens stay valid until they expire, so the plan pairs this with revoke-sessions.
/// </summary>
public sealed class RevokeOAuthGrantAction(ActionServices services, ProtectedIdentityGuard guard, IOAuthGrantClient grants)
    : ResponseActionBase(services)
{
    public const string PrincipalIdParameter = "principalId";
    public const string ClientIdParameter = "clientId";
    public const string ResourceIdParameter = "resourceId";
    public const string ScopeParameter = "scope";

    public override string Name => ActionNames.RevokeOAuthGrant;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;
    public override TargetKind TargetKind => TargetKind.Grant;

    public override async Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct)
    {
        if (!IsGrantId(request.TargetId))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Target is not a valid grant ID.");
        }

        var principal = request.GetParameter(PrincipalIdParameter);
        if (!EntityValidator.IsGuid(principal))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Only per-user grants are revoked automatically; tenant-wide consent stays manual.");
        }

        return await guard.CheckAsync(principal!, ct).ConfigureAwait(false);
    }

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        await grants.DeleteGrantAsync(request.TargetId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Delegated grant removed (scopes: {request.GetParameter(ScopeParameter)}). Existing tokens stay valid until they expire.", request.TargetId);
    }

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        var p = record.Parameters;
        if (p is null || !p.TryGetValue(ClientIdParameter, out var client) || string.IsNullOrWhiteSpace(client)
            || !p.TryGetValue(ResourceIdParameter, out var resource) || string.IsNullOrWhiteSpace(resource)
            || !p.TryGetValue(ScopeParameter, out var scope) || string.IsNullOrWhiteSpace(scope)
            || !p.TryGetValue(PrincipalIdParameter, out var principal) || !EntityValidator.IsGuid(principal))
        {
            return ActionResult.Skipped("Grant details not recorded, so it can't be recreated.", GuardCodes.NotFound);
        }

        var id = await grants.CreateGrantAsync(new OAuthGrant("", client, "Principal", principal, resource, scope), ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Delegated grant recreated as {id}.", id);
    }

    /// <summary>Grant IDs are base64url strings.</summary>
    public static bool IsGrantId(string? value) =>
        value is { Length: > 10 and <= 256 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
