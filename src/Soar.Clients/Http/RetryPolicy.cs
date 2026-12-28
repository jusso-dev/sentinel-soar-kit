using System.Net;
using Microsoft.Extensions.Http.Resilience;
using Polly;
using Polly.CircuitBreaker;

namespace Soar.Clients.Http;

/// <summary>
/// Which responses are retried (DESIGN.md 11.1). 429 is always retried, honouring <c>Retry-After</c>,
/// because the request wasn't processed. 5xx, timeouts and network errors are retried only for safe methods
/// (GET, HEAD), so a POST such as <c>isolate</c> is never sent twice. Some POSTs only read, such as a hunting query or a
/// group check: those say so with <see cref="ReadOnly"/>.
///
/// The circuit breaker holds calls back for a few seconds when an API keeps failing. A 429 isn't failing: it says when to come
/// back, and a busy incident gets plenty of them. A call the breaker held back was never sent, so it can always be tried again.
/// </summary>
public static class RetryPolicy
{
    /// <summary>Set on a request that changes nothing, whatever its method.</summary>
    public static HttpRequestOptionsKey<bool> ReadOnly { get; } = new("Soar.ReadOnly");

    public static bool ShouldRetry(HttpMethod method, HttpStatusCode? status, Exception? exception, bool readOnly = false)
    {
        ArgumentNullException.ThrowIfNull(method);
        if (status == HttpStatusCode.TooManyRequests || exception is BrokenCircuitException)
        {
            return true;
        }

        var safe = readOnly || method == HttpMethod.Get || method == HttpMethod.Head;
        if (!safe)
        {
            return false;
        }

        return IsFailure(status, exception);
    }

    /// <summary>Whether this counts towards opening the circuit.</summary>
    public static bool IsFailure(HttpStatusCode? status, Exception? exception) =>
        exception is HttpRequestException or TimeoutException or Polly.Timeout.TimeoutRejectedException
        || (status is { } s && ((int)s >= 500 || s == HttpStatusCode.RequestTimeout));

    public static void Configure(HttpStandardResilienceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        // The library defaults (10 s per attempt, 30 s in total) cut off slow Advanced Hunting queries and can
        // report a POST that the API did process as failed. Activities run for up to 10 minutes.
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(60);
        options.TotalRequestTimeout.Timeout = TimeSpan.FromMinutes(3);
        options.CircuitBreaker.SamplingDuration = TimeSpan.FromMinutes(2); // must be at least twice the attempt timeout
        options.CircuitBreaker.ShouldHandle = args => ValueTask.FromResult(IsFailure(args.Outcome.Result?.StatusCode, args.Outcome.Exception));
        options.Retry.MaxRetryAttempts = 4;
        options.Retry.UseJitter = true;
        options.Retry.ShouldRetryAfterHeader = true;
        options.Retry.ShouldHandle = args =>
        {
            var request = args.Outcome.Result?.RequestMessage ?? args.Context.GetRequestMessage();
            return ValueTask.FromResult(ShouldRetry(
                request?.Method ?? HttpMethod.Post,
                args.Outcome.Result?.StatusCode,
                args.Outcome.Exception,
                request?.Options.TryGetValue(ReadOnly, out var readOnly) == true && readOnly));
        };
    }
}
