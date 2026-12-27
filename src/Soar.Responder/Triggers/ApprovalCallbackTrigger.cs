using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.DurableTask.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Approvals;
using Soar.Core.Options;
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
        if (!RequestBody.TryAuthorize(req.Headers, services, out var principal, out var refused))
        {
            return HttpResults.From(refused!);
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

        var intake = ActivatorUtilities.CreateInstance<IncidentIntake>(services, new DurableOrchestrationGateway(client));
        var result = await intake.AcceptApprovalAsync(principal, instanceId, decision, req.HttpContext.RequestAborted).ConfigureAwait(false);

        return HttpResults.From(result);
    }
}

internal static class RequestBody
{
    public const int MaxApprovalBytes = 64 * 1024;
    private const int MaxInitialBufferBytes = 64 * 1024;

    /// <summary>
    /// Rejects ambiguous duplicate principal headers and unauthorised callers before reading the request body
    /// or resolving downstream orchestration/enrichment services.
    /// </summary>
    public static bool TryAuthorize(IHeaderDictionary headers, IServiceProvider services, out string? principal, out IntakeResult? refused)
    {
        var values = headers[CallerAuthorizer.PrincipalHeader];
        var options = services.GetRequiredService<IOptionsMonitor<SoarOptions>>().CurrentValue;
        var environment = services.GetRequiredService<IHostEnvironment>();
        var logger = services.GetRequiredService<ILogger<IncidentIntake>>();

        if (values.Count > 1 && !(options.Callers.AllowUnauthenticatedLocal && environment.IsDevelopment()))
        {
            logger.LogWarning("Caller refused: multiple {Header} headers present", CallerAuthorizer.PrincipalHeader);
            principal = null;
            refused = new(StatusCodes.Status403Forbidden, "Caller not authorised.");
            return false;
        }

        principal = values.FirstOrDefault();
        refused = IncidentIntake.Authorize(principal, services.GetRequiredService<CallerAuthorizer>(), options, environment, logger);
        return refused is null;
    }

    /// <summary>
    /// Reads at most <paramref name="maxBytes"/> from the HTTP request body, including chunked requests that omit
    /// <c>Content-Length</c> (TM-12).
    /// </summary>
    public static async Task<(bool TooLarge, byte[] Bytes)> ReadBytesAsync(HttpRequest req, int maxBytes, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        if (req.ContentLength > maxBytes)
        {
            return (true, []);
        }

        var initialCapacity = req.ContentLength is > 0 and var len ? (int)Math.Min(len, Math.Min(maxBytes, MaxInitialBufferBytes)) : 4096;
        using var buffer = new MemoryStream(initialCapacity);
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
