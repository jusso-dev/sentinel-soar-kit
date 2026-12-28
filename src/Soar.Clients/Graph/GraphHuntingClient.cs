using System.Text.Json.Nodes;
using System.Xml;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Graph;

/// <summary>Advanced Hunting through Graph <c>POST /security/runHuntingQuery</c> (ThreatHunting.Read.All).</summary>
public sealed class GraphHuntingClient(HttpClient http) : JsonApiClient(http, "Graph"), IHuntingClient
{
    public async Task<IReadOnlyList<JsonObject>> QueryAsync(string query, TimeSpan timespan, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(query);
        if (timespan <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timespan), "Hunting query timespan must be positive.");
        }

        var node = await PostQueryAsync("security/runHuntingQuery", new
        {
            query,
            timespan = XmlConvert.ToString(timespan),
        }, ct).ConfigureAwait(false);
        // No rows is an empty list. Without the list, "nothing found" isn't known, and a phishing report could be called clean on it.
        return [.. RequiredRows(node, "results").Select(AnyCase)];
    }

    /// <summary>Microsoft's documentation shows a query's columns coming back as <c>Timestamp</c> and as <c>timestamp</c>.</summary>
    private static JsonObject AnyCase(JsonObject row)
    {
        var copy = new JsonObject(new JsonNodeOptions { PropertyNameCaseInsensitive = true });
        foreach (var (name, value) in row)
        {
            copy[name] = value?.DeepClone();
        }

        return copy;
    }
}
