using System.Net;
using Microsoft.Extensions.Http.Resilience;
using Polly;

namespace Soar.Clients.Http;

/// <summary>
/// Which responses are retried (DESIGN.md 11.1). 429 is always retried, honouring <c>Retry-After</c>,
/// because the request wasn't processed. 5xx, timeouts and network errors are retried only for safe methods
/// (GET, HEAD), so a POST such as <c>isolate</c> is never sent twice.
/// </summary>
public static class RetryPolicy
{
    public static bool ShouldRetry(HttpMethod method, HttpStatusCode? status, Exception? exception)
    {
        if (status == HttpStatusCode.TooManyRequests)
        {
            return true;
        }

        var safe = method == HttpMethod.Get || method == HttpMethod.Head;
        if (!safe)
        {
            return false;
        }

        if (exception is HttpRequestException or TimeoutException or Polly.Timeout.TimeoutRejectedException)
        {
            return true;
        }

        return status is { } s && ((int)s >= 500 || s == HttpStatusCode.RequestTimeout);
    }

    public static void Configure(HttpStandardResilienceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Retry.MaxRetryAttempts = 4;
        options.Retry.UseJitter = true;
        options.Retry.ShouldRetryAfterHeader = true;
        options.Retry.ShouldHandle = args => ValueTask.FromResult(ShouldRetry(
            (args.Outcome.Result?.RequestMessage ?? args.Context.GetRequestMessage())?.Method ?? HttpMethod.Post,
            args.Outcome.Result?.StatusCode,
            args.Outcome.Exception));
    }
}
