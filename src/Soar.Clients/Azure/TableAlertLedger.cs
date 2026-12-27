using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Data.Tables;
using Soar.Core.State;

namespace Soar.Clients.Azure;

/// <summary>
/// The alert ledger, in the same table as the idempotency results. Its <c>alert-</c> and <c>asked-</c> partitions
/// can't collide with theirs (two hex characters) or with <see cref="TableActionHistory"/>'s.
/// </summary>
public sealed class TableAlertLedger(TableClient table) : IAlertLedger
{
    private const int Parallel = 10;

    /// <summary>The row that says which run has the alert. A correlation ID is a GUID, so no other row can have this key.</summary>
    private const string ClaimRow = "claim";

    public async Task<IReadOnlyList<HandledAlert>> ClaimAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        var won = await ForEachAsync(alerts, async a =>
        {
            var entity = Entity(a, ClaimRow);
            try
            {
                await table.AddEntityAsync(entity, ct).ConfigureAwait(false);
                return a;
            }
            catch (RequestFailedException ex) when (ex.Status == 409)
            {
                // Another run's, or this one's: the SDK sends an insert again when it loses the answer to the first.
                var row = await table.GetEntityIfExistsAsync<TableEntity>(entity.PartitionKey, entity.RowKey, cancellationToken: ct).ConfigureAwait(false);
                return row is { HasValue: true, Value: { } held } && held.GetString(nameof(HandledAlert.CorrelationId)) == a.CorrelationId ? a : null;
            }
        }).ConfigureAwait(false);
        return [.. won.OfType<HandledAlert>()];
    }

    // One row per run rather than per playbook: a run that failed and started again keeps both correlation IDs, and
    // undo needs both to find everything it did.
    public async Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        await ForEachAsync(alerts, async a =>
        {
            await table.UpsertEntityAsync(Entity(a, a.CorrelationId), TableUpdateMode.Replace, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
    }

    private static TableEntity Entity(HandledAlert a, string row) => new(Partition(a.AlertId), $"{a.Playbook}|{row}")
    {
        [nameof(HandledAlert.AlertId)] = a.AlertId,
        [nameof(HandledAlert.Playbook)] = a.Playbook,
        [nameof(HandledAlert.IncidentArmId)] = a.IncidentArmId,
        [nameof(HandledAlert.InstanceId)] = a.InstanceId,
        [nameof(HandledAlert.CorrelationId)] = a.CorrelationId,
    };

    public async Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alertIds);
        var found = await ForEachAsync([.. alertIds.Distinct(StringComparer.OrdinalIgnoreCase)], async id =>
        {
            var rows = new List<HandledAlert>();
            var filter = TableClient.CreateQueryFilter($"PartitionKey eq {Partition(id)}");
            await foreach (var e in table.QueryAsync<TableEntity>(filter, cancellationToken: ct).ConfigureAwait(false))
            {
                rows.Add(new HandledAlert(
                    e.GetString(nameof(HandledAlert.AlertId)) ?? id,
                    e.GetString(nameof(HandledAlert.Playbook)) ?? "",
                    e.GetString(nameof(HandledAlert.IncidentArmId)) ?? "",
                    e.GetString(nameof(HandledAlert.InstanceId)) ?? "",
                    e.GetString(nameof(HandledAlert.CorrelationId)) ?? ""));
            }

            return rows;
        }).ConfigureAwait(false);
        return [.. found.SelectMany(r => r)];
    }

    public Task<Lease?> TryAskAsync(string stepKey, Lease asking, DateTimeOffset now, CancellationToken ct) =>
        TableLeases.TryTakeAsync(table, AskedPartition(stepKey), stepKey, asking, now, ct);

    public Task SetAskedAsync(string stepKey, Lease asked, CancellationToken ct) =>
        TableLeases.SetAsync(table, AskedPartition(stepKey), stepKey, asked, ct);

    public Task ClearAskedAsync(string stepKey, string owner, CancellationToken ct) =>
        TableLeases.ReleaseAsync(table, AskedPartition(stepKey), stepKey, owner, ct);

    /// <summary>An incident can have 150 alerts, so don't send that many requests at once.</summary>
    private static async Task<List<TResult>> ForEachAsync<T, TResult>(IReadOnlyCollection<T> items, Func<T, Task<TResult>> run)
    {
        var results = new List<TResult>(items.Count);
        foreach (var batch in items.Chunk(Parallel))
        {
            results.AddRange(await Task.WhenAll(batch.Select(run)).ConfigureAwait(false));
        }

        return results;
    }

    private static string Partition(string alertId)
    {
        ArgumentNullException.ThrowIfNull(alertId);
        return "alert-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(alertId.ToUpperInvariant())))[..32];
    }

    private static string AskedPartition(string stepKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stepKey);
        if (stepKey.Length < 2)
        {
            throw new ArgumentException("Step key must be at least 2 characters.", nameof(stepKey));
        }

        return "asked-" + stepKey[..2];
    }
}
