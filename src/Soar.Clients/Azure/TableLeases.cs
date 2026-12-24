using Azure;
using Azure.Data.Tables;
using Soar.Core.State;

namespace Soar.Clients.Azure;

/// <summary>
/// Leases in Table Storage. Insert-only first, then a replace that only works if nobody changed the row since it was
/// read, so of two runs that try at the same moment exactly one gets it.
/// </summary>
internal static class TableLeases
{
    private const int MaxAttempts = 5;

    /// <summary>Null when taken, otherwise the lease that's in the way.</summary>
    public static async Task<Lease?> TryTakeAsync(TableClient table, string partition, string key, Lease lease, DateTimeOffset now, CancellationToken ct)
    {
        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            try
            {
                await table.AddEntityAsync(Entity(partition, key, lease), ct).ConfigureAwait(false);
                return null;
            }
            catch (RequestFailedException ex) when (ex.Status == 409)
            {
                // Somebody has or had it. Look at who, and until when.
            }

            var row = await table.GetEntityIfExistsAsync<TableEntity>(partition, key, cancellationToken: ct).ConfigureAwait(false);
            if (row is not { HasValue: true, Value: { } entity })
            {
                continue;
            }

            if (Read(entity) is { } held && held.Blocks(lease.Owner, now))
            {
                return held;
            }

            try
            {
                await table.UpdateEntityAsync(Entity(partition, key, lease), entity.ETag, TableUpdateMode.Replace, ct).ConfigureAwait(false);
                return null;
            }
            catch (RequestFailedException ex) when (ex.Status is 404 or 412)
            {
                // It changed since we read it. Try again.
            }
        }

        throw new InvalidOperationException($"Couldn't settle who has {key} after {MaxAttempts} attempts.");
    }

    public static Task SetAsync(TableClient table, string partition, string key, Lease lease, CancellationToken ct) =>
        table.UpsertEntityAsync(Entity(partition, key, lease), TableUpdateMode.Replace, ct);

    /// <summary>Gives it up, unless another run has it by now.</summary>
    public static async Task ReleaseAsync(TableClient table, string partition, string key, string owner, CancellationToken ct)
    {
        var row = await table.GetEntityIfExistsAsync<TableEntity>(partition, key, cancellationToken: ct).ConfigureAwait(false);
        if (row is not { HasValue: true, Value: { } entity } || Read(entity)?.Owner != owner)
        {
            return;
        }

        try
        {
            await table.DeleteEntityAsync(partition, key, entity.ETag, ct).ConfigureAwait(false);
        }
        catch (RequestFailedException ex) when (ex.Status is 404 or 412)
        {
            // Gone, or another run's.
        }
    }

    private static TableEntity Entity(string partition, string key, Lease lease) => new(partition, key)
    {
        [nameof(Lease.Owner)] = lease.Owner,
        [nameof(Lease.Until)] = lease.Until,
    };

    private static Lease? Read(TableEntity e) =>
        e.GetDateTimeOffset(nameof(Lease.Until)) is { } until ? new Lease(e.GetString(nameof(Lease.Owner)) ?? "", until) : null;
}
