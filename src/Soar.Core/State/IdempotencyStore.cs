using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Soar.Core.Model;

namespace Soar.Core.State;

/// <summary>Stores the result of each action that succeeded so repeats do nothing (DESIGN.md 9.4).</summary>
public interface IIdempotencyStore
{
    Task<ActionResult?> GetAsync(string key, CancellationToken ct);
    Task SetAsync(string key, ActionResult result, CancellationToken ct);

    /// <summary>Forgets a result, so the action can run again. Used when an action is undone.</summary>
    Task RemoveAsync(string key, CancellationToken ct);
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
    private readonly ConcurrentDictionary<string, ActionResult> _results = new(StringComparer.Ordinal);

    public Task<ActionResult?> GetAsync(string key, CancellationToken ct) =>
        Task.FromResult(_results.TryGetValue(key, out var result) ? result : null);

    public Task SetAsync(string key, ActionResult result, CancellationToken ct)
    {
        _results[key] = result;
        return Task.CompletedTask;
    }

    public Task RemoveAsync(string key, CancellationToken ct)
    {
        _results.TryRemove(key, out _);
        return Task.CompletedTask;
    }
}
