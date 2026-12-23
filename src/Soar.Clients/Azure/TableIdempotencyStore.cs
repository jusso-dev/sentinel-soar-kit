using Azure;
using Azure.Data.Tables;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Clients.Azure;

/// <summary>Idempotency results in Table Storage (DESIGN.md 9.4). Partition = first two hex characters of the key.</summary>
public sealed class TableIdempotencyStore(TableClient table) : IIdempotencyStore
{
    public async Task<ActionResult?> GetAsync(string key, CancellationToken ct)
    {
        var response = await table.GetEntityIfExistsAsync<TableEntity>(Partition(key), key, cancellationToken: ct).ConfigureAwait(false);
        if (!response.HasValue || response.Value is null)
        {
            return null;
        }

        var e = response.Value;
        return new ActionResult(
            Enum.TryParse<ActionStatus>(e.GetString("Status"), out var status) ? status : ActionStatus.Succeeded,
            e.GetString("Message") ?? "",
            e.GetString("ExternalId"),
            e.GetString("ErrorCode"));
    }

    public async Task SetAsync(string key, ActionResult result, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(result);
        var entity = new TableEntity(Partition(key), key)
        {
            ["Status"] = result.Status.ToString(),
            ["Message"] = result.Message,
            ["ExternalId"] = result.ExternalId,
            ["ErrorCode"] = result.ErrorCode,
        };
        await table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct).ConfigureAwait(false);
    }

    public async Task RemoveAsync(string key, CancellationToken ct) =>
        await table.DeleteEntityAsync(Partition(key), key, ETag.All, ct).ConfigureAwait(false);

    private static string Partition(string key) => key[..2];
}
