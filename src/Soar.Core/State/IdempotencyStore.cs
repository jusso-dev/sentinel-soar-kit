using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Soar.Core.Model;

namespace Soar.Core.State;

/// <summary>An action that succeeded, and when. Some only count as done for a while (<see cref="Actions.IResponseAction.DoneFor"/>).</summary>
public sealed record DoneAction(ActionResult Result, DateTimeOffset At)
{
    /// <summary>Identifies the step of the run that did it. Null in records from before this was kept.</summary>
    public string? By { get; init; }
}

/// <summary>Stores the result of each action that succeeded so repeats do nothing (DESIGN.md 9.4).</summary>
public interface IIdempotencyStore
{
    Task<DoneAction?> GetAsync(string key, CancellationToken ct);
    Task SetAsync(string key, DoneAction done, CancellationToken ct);

    /// <summary>Forgets a result, so the action can run again. Used when an action is undone.</summary>
    Task RemoveAsync(string key, CancellationToken ct);

    /// <summary>
    /// Takes the right to run this action until <paramref name="until"/>. False when another run has it. Two playbooks can
    /// reach the same action on the same target at the same moment, when neither has a result to find yet.
    /// The same <paramref name="owner"/> can take it again, so a run that crashed half way isn't locked out.
    /// </summary>
    Task<bool> TryClaimAsync(string key, string owner, DateTimeOffset now, DateTimeOffset until, CancellationToken ct);

    Task ReleaseAsync(string key, string owner, CancellationToken ct);
}

public static class IdempotencyKey
{
    /// <summary><c>sha256(incidentArmId + actionName + targetId)</c>, lower-case hex.</summary>
    public static string Compute(string incidentArmId, string actionName, string targetId)
    {
        // A separator stops ("ab","c") and ("a","bc") from hashing the same. ARM IDs and targets are case-insensitive.
        var input = string.Join('\n', incidentArmId.ToUpperInvariant(), actionName, targetId.ToUpperInvariant());
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
    }
}

/// <summary>For tests and local development only. Not shared across instances.</summary>
public sealed class InMemoryIdempotencyStore : IIdempotencyStore
{
    private readonly ConcurrentDictionary<string, DoneAction> _results = new(StringComparer.Ordinal);
    private readonly InMemoryLeases _claims = new();

    public Task<DoneAction?> GetAsync(string key, CancellationToken ct) => Task.FromResult(_results.GetValueOrDefault(key));

    public Task SetAsync(string key, DoneAction done, CancellationToken ct)
    {
        _results[key] = done;
        return Task.CompletedTask;
    }

    public Task<bool> TryClaimAsync(string key, string owner, DateTimeOffset now, DateTimeOffset until, CancellationToken ct) =>
        Task.FromResult(_claims.TryTake(key, new Lease(owner, until), now) is null);

    public Task ReleaseAsync(string key, string owner, CancellationToken ct)
    {
        _claims.Release(key, owner);
        return Task.CompletedTask;
    }

    public Task RemoveAsync(string key, CancellationToken ct)
    {
        _results.TryRemove(key, out _);
        return Task.CompletedTask;
    }
}
