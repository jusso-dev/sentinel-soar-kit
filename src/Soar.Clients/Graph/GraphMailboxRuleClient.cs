using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Inbox rules (DESIGN.md 7.6). List: MailboxSettings.Read. Delete: MailboxSettings.ReadWrite.</summary>
public sealed class GraphMailboxRuleClient(HttpClient http) : JsonApiClient(http, "Graph"), IMailboxRuleClient
{
    private const int MaxPages = 50;

    public async Task<IReadOnlyList<InboxRule>> ListInboxRulesAsync(string userId, CancellationToken ct)
    {
        var rules = new List<InboxRule>();
        var first = $"users/{Segment(userId)}/mailFolders/inbox/messageRules";
        var visited = new HashSet<string>(StringComparer.Ordinal) { first };
        string? next = first;
        for (var pageNumber = 0; next is not null; pageNumber++)
        {
            var page = await GetOrNullAsync(next, ct).ConfigureAwait(false);
            if (page is null)
            {
                break;
            }

            rules.AddRange((page["value"]?.AsArray() ?? []).OfType<JsonObject>().Select(Map));
            next = NextPage(page, visited, pageNumber, MaxPages);
        }

        return rules;
    }

    public async Task<string?> GetFolderNameAsync(string userId, string folderId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"users/{Segment(userId)}/mailFolders/{Segment(folderId)}?$select=displayName", ct).ConfigureAwait(false);
        return (string?)node?["displayName"];
    }

    public async Task DeleteInboxRuleAsync(string userId, string ruleId, CancellationToken ct)
    {
        using var _ = await SendJsonAsync(HttpMethod.Delete, $"users/{Segment(userId)}/mailFolders/inbox/messageRules/{Segment(ruleId)}", null, ct).ConfigureAwait(false);
    }

    internal static InboxRule Map(JsonObject r)
    {
        var conditions = r["conditions"] as JsonObject;
        var actions = r["actions"] as JsonObject;
        return new InboxRule(
            (string?)r["id"] ?? "",
            (string?)r["displayName"] ?? "",
            (bool?)r["isEnabled"] ?? false,
            Recipients(actions?["forwardTo"]),
            Recipients(actions?["redirectTo"]),
            Recipients(actions?["forwardAsAttachmentTo"]),
            (bool?)actions?["delete"] ?? false,
            (bool?)actions?["permanentDelete"] ?? false,
            (bool?)actions?["markAsRead"] ?? false,
            (string?)actions?["moveToFolder"],
            Strings(conditions?["subjectContains"]),
            Strings(conditions?["bodyContains"]),
            Strings(conditions?["bodyOrSubjectContains"]),
            Strings(conditions?["senderContains"]),
            Recipients(conditions?["fromAddresses"]));
    }

    private static List<string> Strings(JsonNode? node) =>
        [.. (node as JsonArray ?? []).Select(n => (string?)n).OfType<string>().Take(50)];

    private static List<string> Recipients(JsonNode? node) =>
        [.. (node as JsonArray ?? []).Select(n => (string?)n?["emailAddress"]?["address"]).OfType<string>().Take(50)];
}
