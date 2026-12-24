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

    /// <summary>
    /// Gives alerts to a run, and returns the ones it got. An alert goes to one run of a playbook only, even when
    /// Sentinel sends "created" and "alert added" at the same moment and both find it free.
    /// </summary>
    Task<IReadOnlyList<HandledAlert>> ClaimAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct);

    /// <summary>Records another attempt by a run that already has these alerts.</summary>
    Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct);

    /// <summary>
    /// Takes the right to ask approvers about a step. Null when this run may ask, otherwise the lease of the run whose
    /// card already has it.
    /// </summary>
    Task<Lease?> TryAskAsync(string stepKey, Lease asking, DateTimeOffset now, CancellationToken ct);

    /// <summary>The card is posted: approvers have until then.</summary>
    Task SetAskedAsync(string stepKey, Lease asked, CancellationToken ct);

    /// <summary>The card couldn't be posted, so another run may ask.</summary>
    Task ClearAskedAsync(string stepKey, string owner, CancellationToken ct);
}

/// <summary>For tests and local development only. Not shared across instances.</summary>
public sealed class InMemoryAlertLedger : IAlertLedger
{
    private readonly ConcurrentDictionary<string, HandledAlert> _alerts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, HandledAlert> _claims = new(StringComparer.Ordinal);
    private readonly InMemoryLeases _asked = new();

    public Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<HandledAlert>>([.. _claims.Values.Concat(_alerts.Values).Where(a => alertIds.Contains(a.AlertId, StringComparer.OrdinalIgnoreCase))]);

    public Task<IReadOnlyList<HandledAlert>> ClaimAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<HandledAlert>>([.. alerts.Where(a => _claims.TryAdd($"{a.AlertId.ToUpperInvariant()}|{a.Playbook}", a))]);

    public Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        foreach (var a in alerts)
        {
            _alerts[$"{a.AlertId.ToUpperInvariant()}|{a.Playbook}|{a.CorrelationId}"] = a;
        }

        return Task.CompletedTask;
    }

    public Task<Lease?> TryAskAsync(string stepKey, Lease asking, DateTimeOffset now, CancellationToken ct) =>
        Task.FromResult(_asked.TryTake(stepKey, asking, now));

    public Task SetAskedAsync(string stepKey, Lease asked, CancellationToken ct)
    {
        _asked.Set(stepKey, asked);
        return Task.CompletedTask;
    }

    public Task ClearAskedAsync(string stepKey, string owner, CancellationToken ct)
    {
        _asked.Release(stepKey, owner);
        return Task.CompletedTask;
    }
}
