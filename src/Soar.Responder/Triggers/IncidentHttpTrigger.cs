using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.DurableTask.Client;
using Microsoft.Extensions.DependencyInjection;
using Soar.Core.Security;
using Soar.Responder.Intake;

namespace Soar.Responder.Triggers;

/// <summary>
/// <c>POST /api/incidents/{playbookType}</c>, called by the thin Logic App workflows with the Sentinel
/// incident trigger body unchanged (DESIGN.md 5.2). Returns 202 once the orchestration is started.
/// Anonymous at the Functions layer: Easy Auth and <see cref="CallerAuthorizer"/> do the work (DESIGN.md 10.4).
/// </summary>
public sealed class IncidentHttpTrigger(IServiceProvider services)
{
    [Function("IncidentHttpTrigger")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "incidents/{playbookType}")] HttpRequest req,
        string playbookType,
        [DurableClient] DurableTaskClient client)
    {
        ArgumentNullException.ThrowIfNull(req);
        var principal = req.Headers[CallerAuthorizer.PrincipalHeader].FirstOrDefault();
        var intake = ActivatorUtilities.CreateInstance<IncidentIntake>(services, new DurableOrchestrationGateway(client));
        if (intake.Authorize(principal) is { } refused)
        {
            return HttpResults.From(refused);
        }

        var (tooLarge, bytes) = await RequestBody.ReadBytesAsync(req, IncidentIntake.MaxBodyBytes, req.HttpContext.RequestAborted).ConfigureAwait(false);
        if (tooLarge)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        var body = Encoding.UTF8.GetString(bytes);
        var result = await intake.AcceptIncidentAsync(principal, playbookType, body, req.HttpContext.RequestAborted).ConfigureAwait(false);

        return HttpResults.From(result);
    }
}
