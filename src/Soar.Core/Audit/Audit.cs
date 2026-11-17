using System.Collections.Concurrent;
using Soar.Core.Model;

namespace Soar.Core.Audit;

/// <summary>One row in <c>SoarAudit_CL</c> (DESIGN.md 9.5).</summary>
public sealed record AuditRecord(
    DateTimeOffset TimeGenerated,
    string IncidentId,
    string Playbook,
    string Action,
    string Target,
    string Mode,
    string Decision,
    string? ApprovedBy,
    string Result,
    string? ErrorCode,
    string CorrelationId,
    string IdempotencyKey,
    long DurationMs,
    string GitSha);

public interface IAuditSink
{
    Task WriteAsync(AuditRecord record, CancellationToken ct);
}

/// <summary>For tests and local development.</summary>
public sealed class InMemoryAuditSink : IAuditSink
{
    private readonly ConcurrentQueue<AuditRecord> _records = new();

    public IReadOnlyList<AuditRecord> Records => [.. _records];

    public Task WriteAsync(AuditRecord record, CancellationToken ct)
    {
        _records.Enqueue(record);
        return Task.CompletedTask;
    }
}

/// <summary>Build metadata stamped on every audit row.</summary>
public sealed record BuildInfo(string GitSha)
{
    public static BuildInfo Unknown { get; } = new("unknown");
}
