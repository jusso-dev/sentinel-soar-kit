using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>User details (User.Read.All) and ID Protection risk (IdentityRiskyUser.Read.All).</summary>
public sealed class GraphUserProfileClient(HttpClient http) : JsonApiClient(http, "Graph"), IUserProfileClient
{
    public async Task<UserProfile?> GetProfileAsync(string idOrUpn, CancellationToken ct)
    {
        var node = await GetOrNullAsync(
            $"users/{Segment(idOrUpn)}?$select=id,userPrincipalName,displayName,department,jobTitle,accountEnabled", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        var id = Str(node, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ApiException("Graph user has no id.");
        }

        return new UserProfile(
            id,
            Str(node, "userPrincipalName") ?? "",
            Str(node, "displayName"),
            Str(node, "department"),
            Str(node, "jobTitle"),
            Bool(node, "accountEnabled") ?? false);
    }

    public async Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"identityProtection/riskyUsers/{Segment(userId)}?$select=riskLevel,riskState", ct).ConfigureAwait(false);
        return node is null ? "none" : Str(node, "riskLevel");
    }
}
