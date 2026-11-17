using Microsoft.Extensions.Options;

namespace Soar.Testing;

/// <summary>An <see cref="IOptionsMonitor{T}"/> whose value tests can change mid-test.</summary>
public sealed class TestOptionsMonitor<T>(T value) : IOptionsMonitor<T>
{
    public T CurrentValue { get; set; } = value;
    public T Get(string? name) => CurrentValue;
    public IDisposable? OnChange(Action<T, string?> listener) => null;
}
