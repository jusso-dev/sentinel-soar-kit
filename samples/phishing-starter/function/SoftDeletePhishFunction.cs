using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace PhishStarter;

/// <summary>
/// The one function: <c>POST /api/phish/soft-delete</c>, called by the Logic App after the approver says yes.
/// Anonymous at the Functions layer because Easy Auth (App Service authentication, set up in infra/main.bicep)
/// already rejects any caller that isn't the Logic App's managed identity before this code runs.
/// </summary>
public sealed class SoftDeletePhishFunction(PhishRemediator remediator)
{
    public const string Route = "phish/soft-delete";
    private const long MaxBodyBytes = 64 * 1024;

    [Function("SoftDeletePhish")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = Route)] HttpRequest req)
    {
        ArgumentNullException.ThrowIfNull(req);
        if (req.ContentLength > MaxBodyBytes)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        SoftDeleteRequest? body;
        try
        {
            body = await req.ReadFromJsonAsync<SoftDeleteRequest>(req.HttpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            return new BadRequestObjectResult(new { error = "Body is not valid JSON." });
        }

        var error = PhishRemediator.Validate(body);
        if (error is not null)
        {
            return new BadRequestObjectResult(new { error });
        }

        var result = await remediator.SoftDeleteAsync(body!, req.HttpContext.RequestAborted).ConfigureAwait(false);
        return result.Status == "failed"
            ? new ObjectResult(result) { StatusCode = StatusCodes.Status502BadGateway }
            : new OkObjectResult(result);
    }
}
