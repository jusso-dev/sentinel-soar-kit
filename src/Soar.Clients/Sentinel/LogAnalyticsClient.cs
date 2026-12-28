using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Monitor.Query;
using Azure.Monitor.Query.Models;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Sentinel;

/// <summary>KQL against the client's Sentinel workspace (Log Analytics Reader).</summary>
public sealed class LogAnalyticsClient(LogsQueryClient logs, string workspaceId) : ISentinelLogsClient
{
    public async Task<IReadOnlyList<JsonObject>> QueryAsync(string query, TimeSpan timespan, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(query);
        var response = await logs.QueryWorkspaceAsync(workspaceId, query, new QueryTimeRange(timespan), cancellationToken: ct).ConfigureAwait(false);
        var result = response.Value;
        if (result.Status != LogsQueryResultStatus.Success)
        {
            throw new ApiException($"Log Analytics query failed ({result.Status}): {result.Error?.Message ?? "unknown error"}");
        }

        // No rows is a table without rows. No table at all says nothing about what's there.
        if (result.AllTables.Count == 0)
        {
            throw new ApiException("Log Analytics answered without a table.");
        }

        var table = result.Table;
        var rows = new List<JsonObject>(table.Rows.Count);
        foreach (var row in table.Rows)
        {
            var obj = new JsonObject();
            for (var i = 0; i < table.Columns.Count; i++)
            {
                obj[table.Columns[i].Name] = ToNode(row[i]);
            }

            rows.Add(obj);
        }

        return rows;
    }

    internal static JsonNode? ToNode(object? value) => value switch
    {
        null => null,
        BinaryData b => ParseBinaryData(b),
        DateTimeOffset d => JsonValue.Create(d),
        _ => JsonSerializer.SerializeToNode(value),
    };

    private static JsonNode? ParseBinaryData(BinaryData data)
    {
        var text = data.ToString();
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(text);
        }
        catch (JsonException)
        {
            return JsonValue.Create(text);
        }
    }
}
