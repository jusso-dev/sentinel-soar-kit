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
            // A 404 is an error too: Graph can't see the mailbox (it's on-premises, or has no licence), which isn't "no rules".
            var page = await GetAsync(next, ct).ConfigureAwait(false);
            rules.AddRange(RequiredItems(page, "value").OfType<JsonObject>().Select(Map));
            next = NextPage(page, visited, pageNumber, MaxPages);
        }

        return rules;
    }

    public async Task<string?> GetFolderNameAsync(string userId, string folderId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"users/{Segment(userId)}/mailFolders/{Segment(folderId)}?$select=displayName", ct).ConfigureAwait(false);
        return Str(node, "displayName");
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
            Str(r, "id") ?? "",
            Str(r, "displayName") ?? "",
            Bool(r, "isEnabled") ?? false,
            Recipients(actions?["forwardTo"]),
            Recipients(actions?["redirectTo"]),
            Recipients(actions?["forwardAsAttachmentTo"]),
            Bool(actions, "delete") ?? false,
            Bool(actions, "permanentDelete") ?? false,
            Bool(actions, "markAsRead") ?? false,
            Str(actions, "moveToFolder"),
            Strings(conditions?["subjectContains"]),
            Strings(conditions?["bodyContains"]),
            Strings(conditions?["bodyOrSubjectContains"]),
            Strings(conditions?["senderContains"]),
            Recipients(conditions?["fromAddresses"]));
    }

    private static List<string> Strings(JsonNode? node) =>
        [.. (node as JsonArray ?? []).Select(Str).OfType<string>().Take(50)];

    private static List<string> Recipients(JsonNode? node) =>
        [.. (node as JsonArray ?? []).Select(n => n is JsonObject o ? Str(o["emailAddress"], "address") : null).OfType<string>().Take(50)];
}
