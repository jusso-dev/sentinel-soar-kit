using Soar.Core.Model;

namespace Soar.Core.Guards;

/// <summary>A safety check that runs inside every action before any API call (DESIGN.md 9.2).</summary>
public interface ITargetGuard
{
    Task<GuardResult> CheckAsync(string targetId, CancellationToken ct);
}
