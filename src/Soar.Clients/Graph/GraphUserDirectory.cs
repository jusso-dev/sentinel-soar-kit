using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Microsoft Graph reads for the guards and approval checks.</summary>
public sealed class GraphUserDirectory(HttpClient http) : JsonApiClient(http, "Graph"), IUserDirectory
{
    private const int MaxPages = 100;

    public async Task<DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"users/{Segment(idOrUpn)}?$select=id,userPrincipalName,accountEnabled,displayName", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        var id = Str(node, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ApiException("Graph user has no id.");
        }

        return new DirectoryUser(
            id,
            Str(node, "userPrincipalName") ?? "",
            // Graph leaves this out when a permission is missing. Reading that as "disabled" would make disable-user skip a live account.
            Bool(node, "accountEnabled") ?? throw new ApiException("Graph user has no accountEnabled."),
            Str(node, "displayName"));
    }

    /// <summary><c>POST /users/{id}/checkMemberGroups</c>: transitive, covers nested groups.</summary>
    public async Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct)
    {
        var node = await PostQueryAsync($"users/{Segment(userId)}/checkMemberGroups",
            new { groupIds = new[] { groupId } }, ct).ConfigureAwait(false);
        return Ids(node).Contains(groupId, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Active roles (including through role-assignable groups) from <c>transitiveMemberOf/microsoft.graph.directoryRole</c>,
    /// plus PIM-eligible roles from <c>roleEligibilitySchedules</c>. For built-in roles the role definition ID is the template ID.
    ///
    /// A role can be made eligible for a group. The schedule then names the group and not its members, so this reads the
    /// tenant's schedules (there are few) and matches them to the user and every group they're in.
    /// </summary>
    public async Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct)
    {
        var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var first = $"users/{Segment(userId)}/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId";
        var visited = new HashSet<string>(StringComparer.Ordinal) { first };
        string? next = first;
        for (var pageNumber = 0; next is not null; pageNumber++)
        {
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            foreach (var role in RequiredItems(page, "value"))
            {
                // Without the permission to read roles, Graph still answers 200 and lists them with everything but the ID left
                // blank. Skipping one would make an administrator look like anybody else.
                roles.Add(Str(role, "roleTemplateId") is { Length: > 0 } id ? id
                    : throw new ApiException("Graph listed a directory role without its roleTemplateId. The identity may lack RoleManagement.Read.Directory."));
            }

            next = NextPage(page, visited, pageNumber, MaxPages);
        }

        HashSet<string>? principals = null;
        first = "roleManagement/directory/roleEligibilitySchedules?$select=principalId,roleDefinitionId";
        visited = new HashSet<string>(StringComparer.Ordinal) { first };
        next = first;
        for (var pageNumber = 0; next is not null; pageNumber++)
        {
            JsonNode? page;
            try
            {
                page = await GetAsync(next, ct).ConfigureAwait(false);
            }
            catch (ApiException ex) when (IsPremiumLicenceRequired(ex))
            {
                // No Entra ID P2 or Governance licence means PIM isn't available, so nobody can hold an eligible
                // role and the active roles above are the complete set. Any other failure still throws (fail closed).
                break;
            }

            foreach (var schedule in RequiredItems(page, "value"))
            {
                if (schedule is not JsonObject entry || !entry.ContainsKey("principalId"))
                {
                    throw new ApiException("Graph listed an eligible role without saying whose it is.");
                }

                // Null: whoever had it is gone.
                if (Str(schedule, "principalId") is { } principal)
                {
                    if (principal.Length == 0)
                    {
                        throw new ApiException("Graph listed an eligible role without saying whose it is.");
                    }

                    principals ??= new([userId, .. await GetGroupIdsAsync(userId, ct).ConfigureAwait(false)], StringComparer.OrdinalIgnoreCase);
                    if (principals.Contains(principal))
                    {
                        roles.Add(Str(schedule, "roleDefinitionId") is { Length: > 0 } id ? id
                            : throw new ApiException("Graph listed an eligible role without its roleDefinitionId."));
                    }
                }
            }

            next = NextPage(page, visited, pageNumber, MaxPages);
        }

        return roles;
    }

    /// <summary><c>POST /users/{id}/getMemberGroups</c>: every security group, nested ones too. Fails past 11,000, so it fails closed.</summary>
    private async Task<IEnumerable<string>> GetGroupIdsAsync(string userId, CancellationToken ct)
    {
        var node = await PostQueryAsync($"users/{Segment(userId)}/getMemberGroups", new { securityEnabledOnly = true }, ct).ConfigureAwait(false);
        return Ids(node);
    }

    /// <summary>A reply that is a list of IDs. A blank one could be the group that protects somebody, so it isn't skipped.</summary>
    private static List<string> Ids(JsonNode? node) =>
        [.. RequiredItems(node, "value").Select(v => Str(v) is { Length: > 0 } id ? id : throw new ApiException("Graph returned a blank ID in a list of groups."))];

    // Graph answers 400 AadPremiumLicenseRequired for PIM endpoints in tenants without Entra ID P2 (seen in the
    // dev tenant, 18-11-2026).
    internal static bool IsPremiumLicenceRequired(ApiException ex) =>
        ex.StatusCode == System.Net.HttpStatusCode.BadRequest
        && ex.Message.Contains("\"AadPremiumLicenseRequired\"", StringComparison.Ordinal);
}
