using System.Net;
using System.Net.Http.Json;
using System.Net.Mail;
using Azure.Core;
using Microsoft.Extensions.Logging;

namespace PhishStarter;

/// <summary>One email, as the Logic App sends it: the MailMessage entity's network message ID and recipient.</summary>
public sealed record PhishMessage(string? NetworkMessageId, string? Recipient);

/// <summary>Body of <c>POST /api/phish/soft-delete</c>. The Logic App builds it after the approver says yes.</summary>
public sealed record SoftDeleteRequest(string? IncidentId, string? ApprovedBy, IReadOnlyList<PhishMessage>? Messages);

/// <summary>What the function returns. The Logic App writes <see cref="Summary"/> to the incident as a comment.</summary>
public sealed record SoftDeleteResult(string Status, int Count, string? TrackingUrl, string Summary);

public sealed record PhishSettings(bool DryRun);

/// <summary>
/// The backend logic: check the request, then ask Defender for Office 365 to soft delete the messages with Graph
/// <c>POST /security/collaboration/analyzedEmails/remediate</c> (application permission
/// <c>SecurityAnalyzedMessage.ReadWrite.All</c>). Graph answers 202 and a Location header that links to the
/// Defender action centre. In DryRun nothing is sent to Graph.
/// </summary>
public sealed class PhishRemediator(HttpClient http, TokenCredential credential, PhishSettings settings, ILogger<PhishRemediator> logger)
{
    public const int MaxMessages = 50;
    public static readonly Uri GraphBaseUrl = new("https://graph.microsoft.com/v1.0/");
    private static readonly string[] GraphScope = ["https://graph.microsoft.com/.default"];

    /// <summary>Returns why the request is unusable, or null when it is fine.</summary>
    public static string? Validate(SoftDeleteRequest? request)
    {
        if (request is null)
        {
            return "Body is missing.";
        }

        if (string.IsNullOrWhiteSpace(request.IncidentId) || request.IncidentId.Length > 500 || request.IncidentId.Any(char.IsControl))
        {
            return "incidentId is required and must be a single line of at most 500 characters.";
        }

        if (request.Messages is not { Count: > 0 and <= MaxMessages })
        {
            return $"messages must hold 1 to {MaxMessages} items.";
        }

        foreach (var m in request.Messages)
        {
            if (m is null)
            {
                return "Every message must be an object.";
            }

            if (m.NetworkMessageId is not { Length: 36 } || !Guid.TryParseExact(m.NetworkMessageId, "D", out _))
            {
                return "Every networkMessageId must be a GUID.";
            }

            if (!IsEmailAddress(m.Recipient))
            {
                return "Every recipient must be a plain email address.";
            }
        }

        return null;
    }

    public async Task<SoftDeleteResult> SoftDeleteAsync(SoftDeleteRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var messages = request.Messages!
            .DistinctBy(m => (m.NetworkMessageId!.ToUpperInvariant(), m.Recipient!.ToUpperInvariant()))
            .ToList();

        if (settings.DryRun)
        {
            logger.LogInformation("DryRun: would soft delete {Count} message(s) for incident {IncidentId}", messages.Count, request.IncidentId);
            return new("dryRun", messages.Count, null,
                $"DryRun: would soft delete {messages.Count} message(s). Nothing was changed. Set Phish__DryRun to false to act.");
        }

        var incidentLabel = Truncate(Sanitize(request.IncidentId!.Trim().TrimEnd('/').Split('/')[^1]), 60);
        var approver = string.IsNullOrWhiteSpace(request.ApprovedBy) ? "an approver" : Truncate(Sanitize(request.ApprovedBy.Trim()), 120);
        var body = new
        {
            displayName = $"Phishing starter: incident {incidentLabel}",
            description = $"Approved by {approver} from a Sentinel approval email.",
            severity = "medium",
            action = "softDelete",
            remediateSendersCopy = false,
            analyzedEmails = messages.Select(m => new { networkMessageId = m.NetworkMessageId, recipientEmailAddress = m.Recipient }).ToArray(),
        };

        var token = await credential.GetTokenAsync(new TokenRequestContext(GraphScope), ct).ConfigureAwait(false);
        using var message = new HttpRequestMessage(HttpMethod.Post, "security/collaboration/analyzedEmails/remediate")
        {
            Content = JsonContent.Create(body),
        };
        message.Headers.Authorization = new("Bearer", token.Token);

        using var response = await http.SendAsync(message, ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Accepted)
        {
            var detail = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            logger.LogWarning("Graph remediate returned {Status}: {Detail}", (int)response.StatusCode, Truncate(detail, 500));
            return new("failed", messages.Count, null,
                $"Graph returned {(int)response.StatusCode} {response.StatusCode}; nothing was deleted. {Truncate(detail, 300)}");
        }

        var tracking = response.Headers.Location?.ToString();
        logger.LogInformation("Soft delete submitted for {Count} message(s), incident {IncidentId}", messages.Count, request.IncidentId);
        var summary = tracking is null
            ? $"Soft delete submitted to Defender for {messages.Count} message(s). Check the Defender action centre for status."
            : $"Soft delete submitted to Defender for {messages.Count} message(s). Track it in the Defender action centre: {tracking}";
        return new("submitted", messages.Count, tracking, summary);
    }

    private static bool IsEmailAddress(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 254
        && !value.Any(char.IsControl)
        && MailAddress.TryCreate(value, out var address)
        && string.Equals(address.Address, value, StringComparison.OrdinalIgnoreCase)
        && address.Host.Contains('.', StringComparison.Ordinal);

    private static string Sanitize(string value) => string.Concat(value.Select(c => char.IsControl(c) ? ' ' : c));

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];
}
