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
    public const int MaxBodyBytes = 64 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Function("SoftDeletePhish")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = Route)] HttpRequest req)
    {
        ArgumentNullException.ThrowIfNull(req);
        if (req.ContentLength > MaxBodyBytes)
        {
            return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
        }

        byte[] raw;
        using (var buffer = new MemoryStream())
        {
            var chunk = new byte[8192];
            var total = 0;
            while (true)
            {
                var read = await req.Body.ReadAsync(chunk, req.HttpContext.RequestAborted).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > MaxBodyBytes)
                {
                    return new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
                }

                buffer.Write(chunk, 0, read);
            }

            raw = buffer.ToArray();
        }

        SoftDeleteRequest? body;
        try
        {
            body = JsonSerializer.Deserialize<SoftDeleteRequest>(raw, Json);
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
