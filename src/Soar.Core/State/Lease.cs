namespace Soar.Core.State;

/// <summary>Something one run holds until a time, so others leave it alone.</summary>
public sealed record Lease(string Owner, DateTimeOffset Until)
{
    /// <summary>Whether this stops <paramref name="other"/> from taking it.</summary>
    public bool Blocks(string other, DateTimeOffset now) => Until > now && !string.Equals(Owner, other, StringComparison.Ordinal);
}

/// <summary>For the in-memory stores: tests and local development only.</summary>
internal sealed class InMemoryLeases
{
    private readonly Dictionary<string, Lease> _held = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    /// <summary>Null when taken, otherwise the lease that's in the way.</summary>
    public Lease? TryTake(string key, Lease lease, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (_held.TryGetValue(key, out var held) && held.Blocks(lease.Owner, now))
            {
                return held;
            }

            _held[key] = lease;
            return null;
        }
    }

    public void Set(string key, Lease lease)
    {
        lock (_gate)
        {
            _held[key] = lease;
        }
    }

    public void Release(string key, string owner)
    {
        lock (_gate)
        {
            if (_held.TryGetValue(key, out var held) && held.Owner == owner)
            {
                _held.Remove(key);
            }
        }
    }
}
