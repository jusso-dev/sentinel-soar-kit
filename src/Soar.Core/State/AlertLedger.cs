using System.Collections.Concurrent;

namespace Soar.Core.State;

/// <summary>One alert given to one run of a playbook.</summary>
public sealed record HandledAlert(string AlertId, string Playbook, string IncidentArmId, string InstanceId, string CorrelationId);

/// <summary>
/// Which run dealt with which alert, and what approvers were asked recently. Keyed on the alert, not the incident:
/// Defender adds alerts to incidents and moves them between incidents when it merges them, and the alert's ID is the
/// one thing that doesn't change (DESIGN.md 5.7).
/// </summary>
public interface IAlertLedger
{
    /// <summary>Everything recorded for these alerts, for every playbook.</summary>
    Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct);

    Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct);

    /// <summary>The run whose approval card has this step on it, if one was posted and hasn't timed out.</summary>
    Task<AskedStep?> FindAskedAsync(string stepKey, CancellationToken ct);

    Task SetAskedAsync(string stepKey, AskedStep asked, CancellationToken ct);
}

public sealed record AskedStep(string InstanceId, DateTimeOffset Until);

/// <summary>For tests and local development only. Not shared across instances.</summary>
public sealed class InMemoryAlertLedger : IAlertLedger
{
    private readonly ConcurrentDictionary<string, HandledAlert> _alerts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, AskedStep> _asked = new(StringComparer.Ordinal);

    public Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<HandledAlert>>([.. _alerts.Values.Where(a => alertIds.Contains(a.AlertId, StringComparer.OrdinalIgnoreCase))]);

    public Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        foreach (var a in alerts)
        {
            _alerts[$"{a.AlertId.ToUpperInvariant()}|{a.Playbook}|{a.CorrelationId}"] = a;
        }

        return Task.CompletedTask;
    }

    public Task<AskedStep?> FindAskedAsync(string stepKey, CancellationToken ct) => Task.FromResult(_asked.GetValueOrDefault(stepKey));

    public Task SetAskedAsync(string stepKey, AskedStep asked, CancellationToken ct)
    {
        _asked[stepKey] = asked;
        return Task.CompletedTask;
    }
}
