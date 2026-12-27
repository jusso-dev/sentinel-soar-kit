using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.DurableTask.Client;
using Microsoft.Extensions.DependencyInjection;
using Soar.Core.Approvals;
using Soar.Core.Security;
using Soar.Responder.Intake;

namespace Soar.Responder.Triggers;

/// <summary>
/// <c>POST /api/approvals/{instanceId}</c>, called by the approval Logic App with the Teams card response
/// (DESIGN.md 5.5). The Durable built-in HTTP management APIs are not exposed; this is the only way to
/// signal an orchestration.
/// </summary>
public sealed class ApprovalCallbackTrigger(IServiceProvider services)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Function("ApprovalCallbackTrigger")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "approvals/{instanceId}")] HttpRequest req,
        string instanceId,
        [DurableClient] DurableTaskClient client)
    {
        ArgumentNullException.ThrowIfNull(req);
        var principal = req.Headers[CallerAuthorizer.PrincipalHeader].FirstOrDefault();
        var intake = ActivatorUtilities.CreateInstance<IncidentIntake>(services, new DurableOrchestrationGateway(client));
        if (intake.Authorize(principal) is { } refused)
        {
            return HttpResults.From(refused);
        }

        var (tooLarge, bytes) = await RequestBody.ReadBytesAsync(req, RequestBody.MaxApprovalBytes, req.HttpContext.RequestAborted).ConfigureAwait(false);
        if (tooLarge)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        ApprovalDecision? decision;
        try
        {
            decision = JsonSerializer.Deserialize<ApprovalDecision>(bytes, Json);
        }
        catch (JsonException)
        {
            decision = null;
        }

        var result = await intake.AcceptApprovalAsync(principal, instanceId, decision, req.HttpContext.RequestAborted).ConfigureAwait(false);

        return HttpResults.From(result);
    }
}

internal static class RequestBody
{
    public const int MaxApprovalBytes = 64 * 1024;

    /// <summary>
    /// Reads at most <paramref name="maxBytes"/> from the HTTP request body, including chunked requests that omit
    /// <c>Content-Length</c> (TM-12).
    /// </summary>
    public static async Task<(bool TooLarge, byte[] Bytes)> ReadBytesAsync(HttpRequest req, int maxBytes, CancellationToken ct)
    {
        if (req.ContentLength > maxBytes)
        {
            return (true, []);
        }

        using var buffer = new MemoryStream(req.ContentLength is > 0 and var len ? (int)Math.Min(len, maxBytes) : 4096);
        var chunk = new byte[Math.Min(16 * 1024, maxBytes + 1)];
        var total = 0;
        while (true)
        {
            var read = await req.Body.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read == 0)
            {
                return (false, buffer.ToArray());
            }

            total += read;
            if (total > maxBytes)
            {
                return (true, []);
            }

            buffer.Write(chunk, 0, read);
        }
    }
}

internal static class HttpResults
{
    public static IActionResult From(IntakeResult result) => new ObjectResult(new
    {
        message = result.Message,
        instanceId = result.InstanceId,
        correlationId = result.CorrelationId,
    })
    { StatusCode = result.StatusCode };
}
