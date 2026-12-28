using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Microsoft Graph writes for user response (DESIGN.md 6.2).</summary>
public sealed class GraphIdentityResponseClient(HttpClient http) : JsonApiClient(http, "Graph"), IIdentityResponseClient
{
    public async Task RevokeSignInSessionsAsync(string userId, CancellationToken ct)
    {
        using var _ = await SendJsonAsync(HttpMethod.Post, $"users/{Segment(userId)}/revokeSignInSessions", null, ct).ConfigureAwait(false);
    }

    public async Task SetAccountEnabledAsync(string userId, bool enabled, CancellationToken ct)
    {
        using var _ = await SendJsonAsync(HttpMethod.Patch, $"users/{Segment(userId)}", new { accountEnabled = enabled }, ct).ConfigureAwait(false);
    }

    public async Task ConfirmCompromisedAsync(string userId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        using var _ = await SendJsonAsync(HttpMethod.Post, "identityProtection/riskyUsers/confirmCompromised",
            new { userIds = new[] { userId } }, ct).ConfigureAwait(false);
    }

    public async Task SetForceChangePasswordAsync(string userId, bool force, CancellationToken ct)
    {
        // Only the flag: no password is set, so the user picks one at next sign-in.
        using var _ = await SendJsonAsync(HttpMethod.Patch, $"users/{Segment(userId)}",
            new { passwordProfile = new { forceChangePasswordNextSignIn = force } }, ct).ConfigureAwait(false);
    }

    /// <summary>404: the user isn't at risk, and never was.</summary>
    public async Task<bool> IsConfirmedCompromisedAsync(string userId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"identityProtection/riskyUsers/{Segment(userId)}?$select=riskState", ct).ConfigureAwait(false);
        return node is not null && string.Equals(Str(node, "riskState") ?? throw new ApiException("Risky user has no riskState."), "confirmedCompromised", StringComparison.OrdinalIgnoreCase);
    }

    public async Task DismissRiskAsync(string userId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        using var _ = await SendJsonAsync(HttpMethod.Post, "identityProtection/riskyUsers/dismiss",
            new { userIds = new[] { userId } }, ct).ConfigureAwait(false);
    }
}
