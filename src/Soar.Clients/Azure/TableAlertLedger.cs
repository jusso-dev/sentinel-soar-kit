using System.Security.Cryptography;
using System.Text;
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

    // One row per run rather than per playbook: a run that failed and started again keeps both correlation IDs, and
    // undo needs both to find everything it did.
    public async Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        await ForEachAsync(alerts, async a =>
        {
            var entity = new TableEntity(Partition(a.AlertId), $"{a.Playbook}|{a.CorrelationId}")
            {
                [nameof(HandledAlert.AlertId)] = a.AlertId,
                [nameof(HandledAlert.Playbook)] = a.Playbook,
                [nameof(HandledAlert.IncidentArmId)] = a.IncidentArmId,
                [nameof(HandledAlert.InstanceId)] = a.InstanceId,
                [nameof(HandledAlert.CorrelationId)] = a.CorrelationId,
            };
            await table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct)
    {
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

    public async Task<AskedStep?> FindAskedAsync(string stepKey, CancellationToken ct)
    {
        var row = await table.GetEntityIfExistsAsync<TableEntity>(AskedPartition(stepKey), stepKey, cancellationToken: ct).ConfigureAwait(false);
        return row is { HasValue: true, Value: { } e } && e.GetDateTimeOffset(nameof(AskedStep.Until)) is { } until
            ? new AskedStep(e.GetString(nameof(AskedStep.InstanceId)) ?? "", until)
            : null;
    }

    public async Task SetAskedAsync(string stepKey, AskedStep asked, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(asked);
        var entity = new TableEntity(AskedPartition(stepKey), stepKey)
        {
            [nameof(AskedStep.InstanceId)] = asked.InstanceId,
            [nameof(AskedStep.Until)] = asked.Until,
        };
        await table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct).ConfigureAwait(false);
    }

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

    private static string Partition(string alertId) =>
        "alert-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(alertId.ToUpperInvariant())))[..32];

    private static string AskedPartition(string stepKey) => "asked-" + stepKey[..2];
}
