using Azure.Monitor.Ingestion;
using Soar.Core.Audit;

namespace Soar.Clients.Azure;

/// <summary>Writes audit rows to <c>SoarAudit_CL</c> through the Logs Ingestion API (DESIGN.md 9.5).</summary>
public sealed class LogsIngestionAuditSink(LogsIngestionClient client, string ruleId, string streamName) : IAuditSink
{
    public async Task WriteAsync(AuditRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        await client.UploadAsync(ruleId, streamName, new[] { record }, cancellationToken: ct).ConfigureAwait(false);
    }
}
