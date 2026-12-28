using System.Net;

namespace Soar.Clients.Http;

/// <summary>A non-success response from a Microsoft API. The body is truncated so it can't flood logs.</summary>
public sealed class ApiException : Exception, Soar.Core.Abstractions.IApiError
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

    public bool Refused => (int)StatusCode is >= 400 and < 500 && StatusCode != HttpStatusCode.RequestTimeout;

    internal const int MaxBodyLength = 500;

    private static string Truncate(string? body)
    {
        if (string.IsNullOrEmpty(body) || body.Length <= MaxBodyLength)
        {
            return body ?? "";
        }

        var cut = char.IsHighSurrogate(body[MaxBodyLength - 1]) ? MaxBodyLength - 1 : MaxBodyLength;
        return body[..cut] + "…";
    }
}
