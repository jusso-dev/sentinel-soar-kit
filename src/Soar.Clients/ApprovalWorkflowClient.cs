using System.Text.Json;
using Soar.Clients.Http;
using Soar.Core.Approvals;

namespace Soar.Clients;

/// <summary>
/// Calls the approval workflow's trigger URL. The workflow posts the card, waits, and POSTs the decision to
/// <c>{ResponderBaseUrl}/api/approvals/{instanceId}</c>.
/// </summary>
public sealed class ApprovalWorkflowClient(HttpClient http, Uri workflowUrl, Uri responderBaseUrl) : IApprovalRequester
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = new
        {
            request.InstanceId,
            request.IncidentArmId,
            request.IncidentTitle,
            Severity = request.Severity.ToString(),
            request.Playbook,
            request.Steps,
            request.Notes,
            TimeoutMinutes = (int)request.Timeout.TotalMinutes,
            request.CorrelationId,
            CallbackUrl = CallbackUrl(responderBaseUrl, request.InstanceId),
            Card = card,
        };

        // Buffered, not PostAsJsonAsync: that streams with chunked encoding and no Content-Length, and the Logic
        // App trigger then records no body, so triggerBody() is null (found in the dev tenant: every card failed).
        using var content = WorkflowContent.Json(payload, Json);
        using var response = await http.PostAsync(workflowUrl, content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Never echo the trigger URL: it carries a SAS signature.
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new ApiException(response.StatusCode, "Approval workflow", body);
        }
    }

    public static Uri CallbackUrl(Uri responderBaseUrl, string instanceId) =>
        new(responderBaseUrl, $"api/approvals/{Uri.EscapeDataString(instanceId)}");
}

/// <summary>Used when no approval workflow is configured (local dev): logs and leaves the orchestration to time out.</summary>
public sealed class NullApprovalRequester : IApprovalRequester
{
    public Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct) => Task.CompletedTask;
}
