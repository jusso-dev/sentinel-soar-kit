using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Soar.Clients.Http;

/// <summary>Small helpers shared by the typed clients.</summary>
public abstract class JsonApiClient(HttpClient http, string apiName)
{
    /// <summary>Names go out exactly as written here. Defender's are case-sensitive, and some start with a capital: <c>Comment</c>.</summary>
    protected static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { PropertyNamingPolicy = null };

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

    /// <summary>The relative path of <c>@odata.nextLink</c>, or null. Refuses links to another origin, userinfo, or outside the API base path.</summary>
    protected string? NextLink(JsonNode? page)
    {
        // A blank link isn't the end of the list. It falls through and is refused, so a short read can't pass as a full one.
        if (Str(page, "@odata.nextLink") is not { } link)
        {
            return null;
        }

        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri)
            || Http.BaseAddress is null
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.Equals(uri.Scheme, Http.BaseAddress.Scheme, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(uri.Host, Http.BaseAddress.Host, StringComparison.OrdinalIgnoreCase)
            || uri.Port != Http.BaseAddress.Port)
        {
            throw new ApiException($"{apiName} nextLink points at an unexpected host.");
        }

        var target = string.IsNullOrEmpty(uri.Fragment) ? uri : new Uri(uri.GetLeftPart(UriPartial.Query));
        var basePath = Http.BaseAddress.AbsolutePath;
        if (!basePath.EndsWith('/'))
        {
            basePath = basePath[..(basePath.LastIndexOf('/') + 1)];
        }

        if (!target.AbsolutePath.StartsWith(basePath, StringComparison.Ordinal)
            || target.AbsolutePath.Split('/').Any(s => Uri.UnescapeDataString(s) is "." or ".."))
        {
            throw new ApiException($"{apiName} nextLink points outside the expected API base path.");
        }

        return Http.BaseAddress.MakeRelativeUri(target).ToString();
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
            var body = await ReadErrorSnippetAsync(response.Content, ct).ConfigureAwait(false);
            throw new ApiException(response.StatusCode, apiName, body);
        }
    }

    internal static async Task<string> ReadErrorSnippetAsync(HttpContent content, CancellationToken ct)
    {
        const int limit = ApiException.MaxBodyLength + 1;
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        var buffer = new char[limit];
        var total = 0;
        while (total < limit)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(total, limit - total), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return new string(buffer, 0, total);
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

    // A missing or null value reads as empty. A value of the wrong type throws, because the guards act on these reads:
    // "no roles" or "no tags" from a malformed reply would let an action through (fail closed).

    protected static IEnumerable<JsonNode?> Items(JsonNode? node, string property) =>
        Property(node, property) switch
        {
            null => [],
            JsonArray array => array,
            _ => throw new ApiException($"Unexpected response: '{property}' is not an array."),
        };

    /// <summary>As <see cref="Items"/>, but the array must be there. For collections a safety check depends on.</summary>
    protected static IEnumerable<JsonNode?> RequiredItems(JsonNode? node, string property) =>
        Property(node, property) is null
            ? throw new ApiException($"Unexpected response: '{property}' is missing.")
            : Items(node, property);

    /// <summary>The rows of a list that has to be there. One that can't be read isn't skipped: it could be the one that matters.</summary>
    protected static IEnumerable<JsonObject> RequiredRows(JsonNode? node, string property) =>
        RequiredItems(node, property).Select(r => r as JsonObject ?? throw new ApiException($"Unexpected response: '{property}' has something other than an object in it."));

    protected static string? Str(JsonNode? node) =>
        node is null ? null
        : node is JsonValue value && value.TryGetValue<string>(out var text) ? text
        : throw new ApiException("Unexpected response: expected a string.");

    protected static string? Str(JsonNode? node, string property) =>
        Property(node, property) switch
        {
            null => null,
            JsonValue value when value.TryGetValue<string>(out var text) => text,
            _ => throw new ApiException($"Unexpected response: '{property}' is not a string."),
        };

    protected static bool? Bool(JsonNode? node, string property) =>
        Property(node, property) switch
        {
            null => null,
            JsonValue value when value.TryGetValue<bool>(out var flag) => flag,
            _ => throw new ApiException($"Unexpected response: '{property}' is not true or false."),
        };

    private static JsonNode? Property(JsonNode? node, string property) =>
        node switch
        {
            null => null,
            JsonObject obj => obj[property],
            _ => throw new ApiException($"Unexpected response: expected an object with '{property}'."),
        };

    /// <summary>Escapes a value for an OData string literal (single quotes doubled).</summary>
    protected static string ODataString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    protected static string Segment(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value is "." or "..")
        {
            throw new ArgumentException("Path segment cannot be '.' or '..'.", nameof(value));
        }

        return Uri.EscapeDataString(value);
    }
}
