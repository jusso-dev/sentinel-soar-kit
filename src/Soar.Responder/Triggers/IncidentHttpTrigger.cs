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
        if (req.ContentLength > IncidentIntake.MaxBodyBytes)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        using var reader = new StreamReader(req.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync(req.HttpContext.RequestAborted).ConfigureAwait(false);

        var intake = ActivatorUtilities.CreateInstance<IncidentIntake>(services, new DurableOrchestrationGateway(client));
        var result = await intake.AcceptIncidentAsync(
            req.Headers[CallerAuthorizer.PrincipalHeader].FirstOrDefault(), playbookType, body, req.HttpContext.RequestAborted).ConfigureAwait(false);

        return HttpResults.From(result);
    }
}
