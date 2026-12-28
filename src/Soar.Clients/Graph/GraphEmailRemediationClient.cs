using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Graph <c>POST /security/collaboration/analyzedEmails/remediate</c>. Returns 202 with a Location header.</summary>
public sealed class GraphEmailRemediationClient(HttpClient http) : JsonApiClient(http, "Graph"), IEmailRemediationClient
{
    public async Task<string?> RemediateAsync(
        string networkMessageId,
        IReadOnlyList<string> recipients,
        EmailRemediationAction action,
        string displayName,
        string description,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(networkMessageId);
        ArgumentNullException.ThrowIfNull(recipients);
        var body = new
        {
            displayName,
            description,
            severity = "medium",
            action = action switch
            {
                EmailRemediationAction.SoftDelete => "softDelete",
                EmailRemediationAction.MoveToInbox => "moveToInbox",
                EmailRemediationAction.MoveToJunk => "moveToJunk",
                EmailRemediationAction.MoveToDeletedItems => "moveToDeletedItems",
                _ => throw new ArgumentOutOfRangeException(nameof(action)),
            },
            remediateSendersCopy = false,
            analyzedEmails = recipients.Select(r => new { networkMessageId, recipientEmailAddress = r }).ToArray(),
        };

        using var response = await SendJsonAsync(HttpMethod.Post, "security/collaboration/analyzedEmails/remediate", body, ct).ConfigureAwait(false);
        return response.Headers.Location?.ToString();
    }
}
