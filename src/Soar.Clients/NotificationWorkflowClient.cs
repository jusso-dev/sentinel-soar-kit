using System.Text.Json;
using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients;

/// <summary>
/// Posts a card through the post-card Logic App workflow. Body:
/// <c>{"card": object, "priority": bool, "email": {"to": [], "subject": "", "html": ""} | null}</c>.
/// The trigger URL carries a SAS signature: never log it.
/// </summary>
public sealed class NotificationWorkflowClient(HttpClient http, Uri workflowUrl) : INotificationClient
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task PostCardAsync(JsonObject card, bool priority, CardEmail? email, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(card);
        var payload = new JsonObject
        {
            ["card"] = card.DeepClone(),
            ["priority"] = priority,
            ["email"] = email is null ? null : new JsonObject
            {
                ["to"] = new JsonArray([.. email.To.Select(t => (JsonNode?)t)]),
                ["subject"] = email.Subject,
                ["html"] = email.Html,
            },
        };

        // Buffered, not PostAsJsonAsync: that streams with chunked encoding and no Content-Length, and the Logic
        // App trigger then records no body, so triggerBody() is null (found in the dev tenant: every card failed).
        using var content = WorkflowContent.Json(payload, Json);
        using var response = await http.PostAsync(workflowUrl, content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var body = await JsonApiClient.ReadErrorSnippetAsync(response.Content, ct).ConfigureAwait(false);
            var failure = new ApiException(response.StatusCode, "Post-card workflow", body);
            // The workflow's own answer (infra/workflows/post-card). A 502 without it is the platform's, and nothing was sent.
            throw response.StatusCode == System.Net.HttpStatusCode.BadGateway && body.Contains("\"TeamsPostFailed\"", StringComparison.Ordinal)
                ? new CardNotPostedException(failure.Message, failure)
                : failure;
        }
    }
}

/// <summary>Used when no post-card workflow is configured: cards are dropped with a warning at startup.</summary>
public sealed class NullNotificationClient : INotificationClient
{
    public Task PostCardAsync(JsonObject card, bool priority, CardEmail? email, CancellationToken ct) => Task.CompletedTask;
}
