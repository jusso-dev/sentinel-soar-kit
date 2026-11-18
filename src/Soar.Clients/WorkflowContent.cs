using System.Net.Http.Headers;
using System.Text.Json;

namespace Soar.Clients;

/// <summary>JSON request bodies for Logic App HTTP triggers.</summary>
internal static class WorkflowContent
{
    /// <summary>
    /// Serialises up front so the request carries Content-Length. A Logic App Request trigger given a chunked body
    /// (what PostAsJsonAsync sends) records no body at all.
    /// </summary>
    public static ByteArrayContent Json<T>(T payload, JsonSerializerOptions options)
    {
        var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(payload, options));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}
