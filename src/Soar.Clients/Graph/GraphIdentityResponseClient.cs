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

    public async Task DismissRiskAsync(string userId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        using var _ = await SendJsonAsync(HttpMethod.Post, "identityProtection/riskyUsers/dismiss",
            new { userIds = new[] { userId } }, ct).ConfigureAwait(false);
    }
}
