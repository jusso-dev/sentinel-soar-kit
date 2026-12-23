using System.Collections.Concurrent;
using Soar.Core.Model;

namespace Soar.Core.State;

/// <summary>
/// What the kit did on each incident that can be undone. The undo playbook reads it; a successful undo removes
/// the entry. The audit table is the permanent record, this is only working state.
/// </summary>
public interface IActionHistory
{
    Task AddAsync(ActionRecord record, CancellationToken ct);

    /// <summary>Oldest first.</summary>
    Task<IReadOnlyList<ActionRecord>> ListAsync(string incidentArmId, CancellationToken ct);

    Task RemoveAsync(ActionRecord record, CancellationToken ct);
}

/// <summary>
/// Counts JSON playbook runs per clock hour, so a playbook that suddenly matches everything falls back to asking
/// for approval instead of acting on its own (docs/playbooks.md, "limits").
/// </summary>
public interface IRunLimiter
{
    /// <summary>Adds one run and returns how many there have been this hour, including this one.</summary>
    Task<int> CountAsync(string playbook, DateTimeOffset now, CancellationToken ct);
}

/// <summary>For tests and local development only. Not shared across instances.</summary>
public sealed class InMemoryActionHistory : IActionHistory, IRunLimiter
{
    private readonly ConcurrentDictionary<string, ActionRecord> _records = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _runs = new(StringComparer.Ordinal);

    public Task AddAsync(ActionRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        _records[KeyOf(record)] = record;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<ActionRecord>> ListAsync(string incidentArmId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<ActionRecord>>([.. _records.Values
            .Where(r => string.Equals(r.IncidentArmId, incidentArmId, StringComparison.OrdinalIgnoreCase))
            .OrderBy(r => r.At)]);

    public Task RemoveAsync(ActionRecord record, CancellationToken ct)
    {
        _records.TryRemove(KeyOf(record), out _);
        return Task.CompletedTask;
    }

    public Task<int> CountAsync(string playbook, DateTimeOffset now, CancellationToken ct) =>
        Task.FromResult(_runs.AddOrUpdate(HourKey(playbook, now), 1, (_, n) => n + 1));

    /// <summary>The idempotency key when recorded, otherwise one computed the same way.</summary>
    public static string KeyOf(ActionRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.Key ?? IdempotencyKey.Compute(record.IncidentArmId, record.ActionName, record.TargetId);
    }

    public static string HourKey(string playbook, DateTimeOffset now) =>
        $"{playbook}_{now.UtcDateTime.ToString("yyyyMMddHH", System.Globalization.CultureInfo.InvariantCulture)}";
}
