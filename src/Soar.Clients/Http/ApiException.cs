using System.Net;

namespace Soar.Clients.Http;

/// <summary>A non-success response from a Microsoft API. The body is truncated so it can't flood logs.</summary>
public sealed class ApiException : Exception
{
    public ApiException() { }
    public ApiException(string message) : base(message) { }
    public ApiException(string message, Exception inner) : base(message, inner) { }

    public ApiException(HttpStatusCode statusCode, string api, string body)
        : base($"{api} returned {(int)statusCode} {statusCode}: {Truncate(body)}")
    {
        StatusCode = statusCode;
    }

    public HttpStatusCode StatusCode { get; }

    private static string Truncate(string body) => body.Length <= 500 ? body : body[..500] + "…";
}
