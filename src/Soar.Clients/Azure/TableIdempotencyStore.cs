using Azure;
using Azure.Data.Tables;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Clients.Azure;

/// <summary>
/// Idempotency results in Table Storage (DESIGN.md 9.4). Partition = first two hex characters of the key. The right to
/// run an action is in <c>doing-</c> partitions of the same table.
/// </summary>
public sealed class TableIdempotencyStore(TableClient table) : IIdempotencyStore
{
    public async Task<DoneAction?> GetAsync(string key, CancellationToken ct)
    {
        var response = await table.GetEntityIfExistsAsync<TableEntity>(Partition(key), key, cancellationToken: ct).ConfigureAwait(false);
        if (!response.HasValue || response.Value is null)
        {
            return null;
        }

        var e = response.Value;
        var rawStatus = e.GetString("Status");
        var status = rawStatus is not null && !int.TryParse(rawStatus, out _) && Enum.TryParse<ActionStatus>(rawStatus, out var parsed) && Enum.IsDefined(parsed)
            ? parsed
            : ActionStatus.Succeeded;
        var result = new ActionResult(
            status,
            e.GetString("Message") ?? "",
            e.GetString("ExternalId"),
            e.GetString("ErrorCode"));
        return new DoneAction(result, e.GetDateTimeOffset("At") ?? e.Timestamp ?? DateTimeOffset.MinValue) { By = e.GetString("By") };
    }

    public async Task SetAsync(string key, DoneAction done, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(done);
        var result = done.Result;
        var entity = new TableEntity(Partition(key), key)
        {
            ["Status"] = result.Status.ToString(),
            ["Message"] = result.Message,
            ["ExternalId"] = result.ExternalId,
            ["ErrorCode"] = result.ErrorCode,
            ["At"] = done.At,
            ["By"] = done.By,
        };
        await table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct).ConfigureAwait(false);
    }

    public async Task RemoveAsync(string key, CancellationToken ct) =>
        await table.DeleteEntityAsync(Partition(key), key, ETag.All, ct).ConfigureAwait(false);

    public async Task<bool> TryClaimAsync(string key, string owner, DateTimeOffset now, DateTimeOffset until, CancellationToken ct) =>
        await TableLeases.TryTakeAsync(table, ClaimPartition(key), key, new Lease(owner, until), now, ct).ConfigureAwait(false) is null;

    public Task ReleaseAsync(string key, string owner, CancellationToken ct) =>
        TableLeases.ReleaseAsync(table, ClaimPartition(key), key, owner, ct);

    private static string Partition(string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (key.Length < 2)
        {
            throw new ArgumentException("Idempotency key must be at least 2 characters.", nameof(key));
        }

        return key[..2];
    }

    private static string ClaimPartition(string key) => "doing-" + Partition(key);
}
