using System.Text.Json;
using Soar.Clients.Http;
using Soar.Core.Approvals;

namespace Soar.Clients;

/// <summary>
/// Calls the approval workflow's trigger URL. The workflow posts the card, waits, and POSTs the decision to
/// <c>api/approvals/{instanceId}</c> on the responder. It builds that URL from its own settings, never from this
/// request, so a caller can't point the workflow's managed identity token at another host.
/// </summary>
public sealed class ApprovalWorkflowClient(HttpClient http, Uri workflowUrl) : IApprovalRequester
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(card);
        var payload = new
        {
            request.InstanceId,
            request.IncidentArmId,
            request.IncidentTitle,
            Severity = request.Severity.ToString(),
            request.Playbook,
            request.Steps,
            request.Notes,
            // Never send PT0M when less than a minute remains (e.g. a later approval round near the deadline), and avoid int overflow.
            TimeoutMinutes = (int)Math.Clamp(Math.Ceiling(request.Timeout.TotalMinutes), 1, int.MaxValue),
            request.CorrelationId,
            request.CardId,
            Card = card,
        };

        // Buffered, not PostAsJsonAsync: that streams with chunked encoding and no Content-Length, and the Logic
        // App trigger then records no body, so triggerBody() is null (found in the dev tenant: every card failed).
        using var content = WorkflowContent.Json(payload, Json);
        using var response = await http.PostAsync(workflowUrl, content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Never echo the trigger URL: it carries a SAS signature.
            var body = await JsonApiClient.ReadErrorSnippetAsync(response.Content, ct).ConfigureAwait(false);
            throw new ApiException(response.StatusCode, "Approval workflow", body);
        }
    }
}

/// <summary>Used when no approval workflow is configured (local dev): logs and leaves the orchestration to time out.</summary>
public sealed class NullApprovalRequester : IApprovalRequester
{
    public Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct) => Task.CompletedTask;
}
