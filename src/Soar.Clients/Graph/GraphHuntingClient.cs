using System.Globalization;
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
        var node = await SendForJsonAsync(HttpMethod.Post, "security/runHuntingQuery", new
        {
            Query = query,
            Timespan = XmlConvert.ToString(timespan),
        }, ct).ConfigureAwait(false);
        return [.. (node?["results"]?.AsArray() ?? []).OfType<JsonObject>()];
    }
}
