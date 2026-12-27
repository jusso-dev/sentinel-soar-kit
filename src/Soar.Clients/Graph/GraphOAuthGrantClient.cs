using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>
/// Delegated permission grants (DESIGN.md 7.9). Service principal lookup: Application.Read.All. List,
/// delete and create grants: DelegatedPermissionGrant.ReadWrite.All.
/// </summary>
public sealed class GraphOAuthGrantClient(HttpClient http) : JsonApiClient(http, "Graph"), IOAuthGrantClient
{
    private const int MaxPages = 100;

    public async Task<ServicePrincipalInfo?> GetServicePrincipalByAppIdAsync(string appId, CancellationToken ct)
    {
        var node = await GetOrNullAsync(
            $"servicePrincipals(appId={Uri.EscapeDataString(ODataString(appId))})?$select=id,appId,displayName,publisherName,verifiedPublisher", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        var verified = node["verifiedPublisher"] as JsonObject;
        return new ServicePrincipalInfo(
            (string?)node["id"] ?? throw new ApiException("Service principal has no id."),
            (string?)node["appId"] ?? appId,
            (string?)node["displayName"],
            (string?)verified?["displayName"] ?? (string?)node["publisherName"],
            !string.IsNullOrEmpty((string?)verified?["verifiedPublisherId"]));
    }

    public async Task<IReadOnlyList<OAuthGrant>> ListGrantsForClientAsync(string clientServicePrincipalId, CancellationToken ct)
    {
        var filter = Uri.EscapeDataString($"clientId eq {ODataString(clientServicePrincipalId)}");
        var grants = new List<OAuthGrant>();
        // Consent phishing apps can hold one grant per user, so follow every page.
        var first = $"oauth2PermissionGrants?$filter={filter}";
        var visited = new HashSet<string>(StringComparer.Ordinal) { first };
        string? next = first;
        for (var pageNumber = 0; next is not null; pageNumber++)
        {
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            grants.AddRange((page?["value"]?.AsArray() ?? []).OfType<JsonObject>().Select(g => new OAuthGrant(
                (string?)g["id"] ?? "",
                (string?)g["clientId"] ?? "",
                (string?)g["consentType"] ?? "",
                (string?)g["principalId"],
                (string?)g["resourceId"] ?? "",
                (string?)g["scope"] ?? "")).Where(g => g.Id.Length > 0));
            next = NextPage(page, visited, pageNumber, MaxPages);
        }

        return grants;
    }

    public async Task DeleteGrantAsync(string grantId, CancellationToken ct)
    {
        using var _ = await SendJsonAsync(HttpMethod.Delete, $"oauth2PermissionGrants/{Segment(grantId)}", null, ct).ConfigureAwait(false);
    }

    public async Task<string> CreateGrantAsync(OAuthGrant grant, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(grant);
        var node = await SendForJsonAsync(HttpMethod.Post, "oauth2PermissionGrants", new
        {
            clientId = grant.ClientId,
            consentType = grant.ConsentType,
            principalId = grant.PrincipalId,
            resourceId = grant.ResourceId,
            scope = grant.Scope,
        }, ct).ConfigureAwait(false);
        return (string?)node?["id"] ?? throw new ApiException("Created grant has no id.");
    }
}
