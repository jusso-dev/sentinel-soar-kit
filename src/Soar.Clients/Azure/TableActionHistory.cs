using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Data.Tables;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Clients.Azure;

/// <summary>
/// Undo records and hourly run counts, in the same table as the idempotency results. Those use two hex characters as
/// the partition, so the <c>undo-</c> and <c>runs</c> partitions can't collide with them.
/// </summary>
public sealed class TableActionHistory(TableClient table) : IActionHistory, IRunLimiter
{
    private const string RecordColumn = "Record";

    /// <summary>
    /// A text column holds 32K characters at most. The record of an email removal lists every recipient, so the biggest ones
    /// don't fit in one, and those are the ones somebody most needs to undo. The rest goes in Record2, Record3 and so on.
    /// </summary>
    private const int MaxColumnLength = 30_000;

    private const string CountColumn = "Count";
    private const string RunsPartition = "runs";
    private const int MaxAttempts = 8;

    public async Task AddAsync(ActionRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        var entity = new TableEntity(Partition(record.IncidentArmId), InMemoryActionHistory.KeyOf(record));
        var json = JsonSerializer.Serialize(record);
        for (var part = 0; part * MaxColumnLength < json.Length; part++)
        {
            var start = part * MaxColumnLength;
            entity[Column(part)] = json[start..Math.Min(start + MaxColumnLength, json.Length)];
        }

        await table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ActionRecord>> ListAsync(string incidentArmId, CancellationToken ct)
    {
        var records = new List<ActionRecord>();
        var filter = TableClient.CreateQueryFilter($"PartitionKey eq {Partition(incidentArmId)}");
        await foreach (var entity in table.QueryAsync<TableEntity>(filter, cancellationToken: ct).ConfigureAwait(false))
        {
            var json = new StringBuilder();
            for (var part = 0; entity.GetString(Column(part)) is { } text; part++)
            {
                json.Append(text);
            }

            if (json.Length > 0 && JsonSerializer.Deserialize<ActionRecord>(json.ToString()) is { } record)
            {
                records.Add(record);
            }
        }

        return [.. records.OrderBy(r => r.At)];
    }

    public async Task RemoveAsync(ActionRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        await table.DeleteEntityAsync(Partition(record.IncidentArmId), InMemoryActionHistory.KeyOf(record), ETag.All, ct).ConfigureAwait(false);
    }

    /// <summary>Read, add one, write back only if nobody else did. Throws after several lost races, which the caller treats as over the limit.</summary>
    public async Task<int> CountAsync(string playbook, DateTimeOffset now, CancellationToken ct)
    {
        var row = InMemoryActionHistory.HourKey(playbook, now);
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                var existing = await table.GetEntityIfExistsAsync<TableEntity>(RunsPartition, row, cancellationToken: ct).ConfigureAwait(false);
                if (!existing.HasValue || existing.Value is null)
                {
                    await table.AddEntityAsync(new TableEntity(RunsPartition, row) { [CountColumn] = 1 }, ct).ConfigureAwait(false);
                    return 1;
                }

                var entity = existing.Value;
                var count = (entity.GetInt32(CountColumn) ?? 0) + 1;
                entity[CountColumn] = count;
                await table.UpdateEntityAsync(entity, entity.ETag, TableUpdateMode.Replace, ct).ConfigureAwait(false);
                return count;
            }
            catch (RequestFailedException ex) when (ex.Status is 404 or 409 or 412 && attempt < MaxAttempts)
            {
                // Another run counted at the same moment. Read it again.
            }
        }
    }

    private static string Column(int part) =>
        part == 0 ? RecordColumn : RecordColumn + (part + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static string Partition(string incidentArmId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(incidentArmId);
        return "undo-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(incidentArmId.ToUpperInvariant())))[..32];
    }
}
