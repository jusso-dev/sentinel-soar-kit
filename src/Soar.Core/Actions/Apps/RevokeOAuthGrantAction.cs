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

    protected override IEnumerable<string> ReliedOnTargets(string targetId, IReadOnlyDictionary<string, string>? parameters) =>
        parameters is not null && parameters.TryGetValue(PrincipalIdParameter, out var principal) && parameters.TryGetValue(ClientIdParameter, out var client)
            ? [$"{principal}|{client}"] : [targetId];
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

    protected override async Task<ActionResult?> LookFirstAsync(ActionRequest request, CancellationToken ct) =>
        await IsGoneAsync(request, ct).ConfigureAwait(false) ? ActionResult.Skipped("The consent was already removed.", GuardCodes.NotFound) : null;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        await grants.DeleteGrantAsync(request.TargetId, ct).ConfigureAwait(false);
        return Removed(request);
    }

    protected override bool CanFindOwnWork => true;

    // It was there when this run looked, just before it asked.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        await IsGoneAsync(request, ct).ConfigureAwait(false) ? Removed(request) : null;

    private static ActionResult Removed(ActionRequest request) =>
        ActionResult.Succeeded($"Delegated grant removed (scopes: {request.GetParameter(ScopeParameter)}). Existing tokens stay valid until they expire.", request.TargetId);

    private async Task<bool> IsGoneAsync(ActionRequest request, CancellationToken ct) =>
        request.GetParameter(ClientIdParameter) is { Length: > 0 } client
        && (await grants.ListGrantsForClientAsync(client, ct).ConfigureAwait(false)).All(g => g.Id != request.TargetId);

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

    /// <summary>The user has the same consent again: it was recreated and the answer got lost, or they gave it themselves.</summary>
    protected override async Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct)
    {
        var p = record.Parameters;
        if (p?.GetValueOrDefault(ClientIdParameter) is not { Length: > 0 } client || p.GetValueOrDefault(ScopeParameter) is not { Length: > 0 } scope)
        {
            return null;
        }

        static string[] Words(string scopes) => scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var same = (await grants.ListGrantsForClientAsync(client, ct).ConfigureAwait(false)).FirstOrDefault(g =>
            string.Equals(g.PrincipalId, p.GetValueOrDefault(PrincipalIdParameter), StringComparison.OrdinalIgnoreCase)
            && string.Equals(g.ResourceId, p.GetValueOrDefault(ResourceIdParameter), StringComparison.OrdinalIgnoreCase)
            && Words(scope).All(s => Words(g.Scope).Contains(s, StringComparer.OrdinalIgnoreCase)));
        return same is null ? null : ActionResult.Succeeded($"The delegated grant is there again as {same.Id}.", same.Id);
    }

    /// <summary>Grant IDs are base64url strings.</summary>
    public static bool IsGrantId(string? value) =>
        value is { Length: > 10 and <= 256 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
