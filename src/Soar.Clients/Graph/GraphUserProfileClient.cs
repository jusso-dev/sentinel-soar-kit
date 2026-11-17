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
        return node is null ? null : new UserProfile(
            (string?)node["id"] ?? throw new ApiException("Graph user has no id."),
            (string?)node["userPrincipalName"] ?? "",
            (string?)node["displayName"],
            (string?)node["department"],
            (string?)node["jobTitle"],
            (bool?)node["accountEnabled"] ?? false);
    }

    public async Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"identityProtection/riskyUsers/{Segment(userId)}?$select=riskLevel,riskState", ct).ConfigureAwait(false);
        return node is null ? "none" : (string?)node["riskLevel"];
    }
}
