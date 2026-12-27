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
        ArgumentException.ThrowIfNullOrWhiteSpace(appId);
        var node = await GetOrNullAsync(
            $"servicePrincipals(appId={Uri.EscapeDataString(ODataString(appId))})?$select=id,appId,displayName,publisherName,verifiedPublisher", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        var id = Str(node, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ApiException("Service principal has no id.");
        }

        var verified = (node as JsonObject)?["verifiedPublisher"] as JsonObject;
        return new ServicePrincipalInfo(
            id,
            Str(node, "appId") ?? appId,
            Str(node, "displayName"),
            Str(verified, "displayName") ?? Str(node, "publisherName"),
            !string.IsNullOrEmpty(Str(verified, "verifiedPublisherId")));
    }

    public async Task<IReadOnlyList<OAuthGrant>> ListGrantsForClientAsync(string clientServicePrincipalId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientServicePrincipalId);
        var filter = Uri.EscapeDataString($"clientId eq {ODataString(clientServicePrincipalId)}");
        var grants = new List<OAuthGrant>();
        // Consent phishing apps can hold one grant per user, so follow every page.
        var first = $"oauth2PermissionGrants?$filter={filter}";
        var visited = new HashSet<string>(StringComparer.Ordinal) { first };
        string? next = first;
        for (var pageNumber = 0; next is not null; pageNumber++)
        {
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            grants.AddRange(Items(page, "value").OfType<JsonObject>().Select(g => new OAuthGrant(
                Str(g, "id") ?? "",
                Str(g, "clientId") ?? "",
                Str(g, "consentType") ?? "",
                Str(g, "principalId"),
                Str(g, "resourceId") ?? "",
                Str(g, "scope") ?? "")).Where(g => !string.IsNullOrWhiteSpace(g.Id)));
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
        return Str(node, "id") is { Length: > 0 } id && !string.IsNullOrWhiteSpace(id)
            ? id
            : throw new ApiException("Created grant has no id.");
    }
}
