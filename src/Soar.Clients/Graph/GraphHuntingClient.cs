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
            Query = query,
            Timespan = XmlConvert.ToString(timespan),
        }, ct).ConfigureAwait(false);
        return [.. Items(node, "results").OfType<JsonObject>()];
    }
}
