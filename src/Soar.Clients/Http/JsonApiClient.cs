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

    /// <summary>The relative path of <c>@odata.nextLink</c>, or null. Refuses links to another scheme, host or port.</summary>
    protected string? NextLink(JsonNode? page)
    {
        var link = (string?)page?["@odata.nextLink"];
        if (link is null)
        {
            return null;
        }

        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri)
            || Http.BaseAddress is null
            || !string.Equals(uri.Scheme, Http.BaseAddress.Scheme, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(uri.Host, Http.BaseAddress.Host, StringComparison.OrdinalIgnoreCase)
            || uri.Port != Http.BaseAddress.Port)
        {
            throw new ApiException($"{apiName} nextLink points at an unexpected host.");
        }

        return Http.BaseAddress.MakeRelativeUri(uri).ToString();
    }

    /// <summary>Advances to the next OData page, refusing cycles or runaway paging (fail closed).</summary>
    protected string? NextPage(JsonNode? page, HashSet<string> visited, int pageNumber, int maxPages)
    {
        ArgumentNullException.ThrowIfNull(visited);
        var next = NextLink(page);
        if (next is null)
        {
            return null;
        }

        if (pageNumber + 1 >= maxPages)
        {
            throw new ApiException($"{apiName} paging exceeded {maxPages} pages.");
        }

        if (!visited.Add(next))
        {
            throw new ApiException($"{apiName} nextLink repeated a previous page.");
        }

        return next;
    }

    protected async Task<JsonNode?> GetAsync(string path, CancellationToken ct)
    {
        using var response = await Http.GetAsync(new Uri(path, UriKind.Relative), ct).ConfigureAwait(false);
        await EnsureSuccessAsync(response, ct).ConfigureAwait(false);
        return await ReadJsonAsync(response, ct).ConfigureAwait(false);
    }

    protected Task<HttpResponseMessage> SendJsonAsync(HttpMethod method, string path, object? body, CancellationToken ct) =>
        SendJsonAsync(method, path, body, readOnly: false, ct);

    private async Task<HttpResponseMessage> SendJsonAsync(HttpMethod method, string path, object? body, bool readOnly, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        request.Options.Set(RetryPolicy.ReadOnly, readOnly);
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

    /// <summary>A POST that only reads, so it's as safe to send again as a GET.</summary>
    protected async Task<JsonNode?> PostQueryAsync(string path, object body, CancellationToken ct)
    {
        using var response = await SendJsonAsync(HttpMethod.Post, path, body, readOnly: true, ct).ConfigureAwait(false);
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

    private async Task<JsonNode?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(text);
        }
        catch (JsonException ex)
        {
            throw new ApiException($"Invalid JSON from {apiName}: {ex.Message}", ex);
        }
    }

    /// <summary>Escapes a value for an OData string literal (single quotes doubled).</summary>
    protected static string ODataString(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    protected static string Segment(string value) => Uri.EscapeDataString(value);
}
