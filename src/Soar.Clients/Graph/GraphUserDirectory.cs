using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Microsoft Graph reads for the guards and approval checks.</summary>
public sealed class GraphUserDirectory(HttpClient http) : JsonApiClient(http, "Graph"), IUserDirectory
{
    public async Task<DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"users/{Segment(idOrUpn)}?$select=id,userPrincipalName,accountEnabled,displayName", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        return new DirectoryUser(
            (string?)node["id"] ?? throw new ApiException("Graph user has no id."),
            (string?)node["userPrincipalName"] ?? "",
            (bool?)node["accountEnabled"] ?? false,
            (string?)node["displayName"]);
    }

    /// <summary><c>POST /users/{id}/checkMemberGroups</c>: transitive, covers nested groups.</summary>
    public async Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct)
    {
        var node = await SendForJsonAsync(HttpMethod.Post, $"users/{Segment(userId)}/checkMemberGroups",
            new { groupIds = new[] { groupId } }, ct).ConfigureAwait(false);
        return node?["value"]?.AsArray().Any(v => string.Equals((string?)v, groupId, StringComparison.OrdinalIgnoreCase)) == true;
    }

    /// <summary>
    /// Active roles (including through role-assignable groups) from <c>transitiveMemberOf/microsoft.graph.directoryRole</c>,
    /// plus PIM-eligible roles from <c>roleEligibilitySchedules</c>. For built-in roles the role definition ID is the template ID.
    /// </summary>
    public async Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct)
    {
        var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string? next = $"users/{Segment(userId)}/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId";
        while (next is not null)
        {
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            foreach (var role in page?["value"]?.AsArray() ?? [])
            {
                if ((string?)role?["roleTemplateId"] is { } id)
                {
                    roles.Add(id);
                }
            }

            next = NextLink(page);
        }

        next = $"roleManagement/directory/roleEligibilitySchedules?$filter=principalId eq {ODataString(userId)}&$select=roleDefinitionId";
        while (next is not null)
        {
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            foreach (var schedule in page?["value"]?.AsArray() ?? [])
            {
                if ((string?)schedule?["roleDefinitionId"] is { } id)
                {
                    roles.Add(id);
                }
            }

            next = NextLink(page);
        }

        return roles;
    }

    // nextLink is absolute; HttpClient accepts it as long as it stays on the Graph host.
    private string? NextLink(System.Text.Json.Nodes.JsonNode? page)
    {
        var link = (string?)page?["@odata.nextLink"];
        if (link is null)
        {
            return null;
        }

        var uri = new Uri(link);
        if (Http.BaseAddress is null || !string.Equals(uri.Host, Http.BaseAddress.Host, StringComparison.OrdinalIgnoreCase))
        {
            throw new ApiException("Graph nextLink points at an unexpected host.");
        }

        return Http.BaseAddress.MakeRelativeUri(uri).ToString();
    }
}
