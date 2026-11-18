using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Soar.Clients.Http;

/// <summary>Small helpers shared by the typed clients.</summary>
public abstract class JsonApiClient(HttpClient http, string apiName)
{
    protected static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    protected HttpClient Http { get; } = http;

    /// <summary>GET that returns null on 404.</summary>
    protected async Task<JsonNode?> GetOrNullAsync(string path, CancellationToken ct)
    {
        using var response = await Http.GetAsync(new Uri(path, UriKind.Relative), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        await EnsureSuccessAsync(response, ct).ConfigureAwait(false);
        return await ReadJsonAsync(response, ct).ConfigureAwait(false);
    }

    /// <summary>The relative path of <c>@odata.nextLink</c>, or null. Refuses links to another host.</summary>
    protected string? NextLink(JsonNode? page)
    {
        var link = (string?)page?["@odata.nextLink"];
        if (link is null)
        {
            return null;
        }

        var uri = new Uri(link);
        if (Http.BaseAddress is null || !string.Equals(uri.Host, Http.BaseAddress.Host, StringComparison.OrdinalIgnoreCase))
        {
            throw new ApiException($"{apiName} nextLink points at an unexpected host.");
        }

        return Http.BaseAddress.MakeRelativeUri(uri).ToString();
    }

    protected async Task<JsonNode?> GetAsync(string path, CancellationToken ct)
    {
        using var response = await Http.GetAsync(new Uri(path, UriKind.Relative), ct).ConfigureAwait(false);
        await EnsureSuccessAsync(response, ct).ConfigureAwait(false);
        return await ReadJsonAsync(response, ct).ConfigureAwait(false);
    }

    protected async Task<HttpResponseMessage> SendJsonAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        if (body is not null)
        {
            request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        }

        var response = await Http.SendAsync(request, ct).ConfigureAwait(false);
        try
        {
            await EnsureSuccessAsync(response, ct).ConfigureAwait(false);
            return response;
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    protected async Task<JsonNode?> SendForJsonAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var response = await SendJsonAsync(method, path, body, ct).ConfigureAwait(false);
        return await ReadJsonAsync(response, ct).ConfigureAwait(false);
    }

    protected async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new ApiException(response.StatusCode, apiName, body);
        }
    }

    private static async Task<JsonNode?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(text) ? null : JsonNode.Parse(text);
    }

    /// <summary>Escapes a value for an OData string literal (single quotes doubled).</summary>
    protected static string ODataString(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    protected static string Segment(string value) => Uri.EscapeDataString(value);
}
