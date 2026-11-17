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
        if (req.ContentLength > 64 * 1024)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        ApprovalDecision? decision;
        try
        {
            decision = await JsonSerializer.DeserializeAsync<ApprovalDecision>(req.Body, Json, req.HttpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            decision = null;
        }

        var intake = ActivatorUtilities.CreateInstance<IncidentIntake>(services, new DurableOrchestrationGateway(client));
        var result = await intake.AcceptApprovalAsync(
            req.Headers[CallerAuthorizer.PrincipalHeader].FirstOrDefault(), instanceId, decision, req.HttpContext.RequestAborted).ConfigureAwait(false);

        return HttpResults.From(result);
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
