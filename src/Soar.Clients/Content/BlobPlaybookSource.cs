using System.Net;
using System.Text;
using Microsoft.Extensions.Logging;
using Soar.Core.Playbooks;

namespace Soar.Clients.Content;

/// <summary>
/// The client's playbooks from the bundle GitOps writes to blob storage (docs/gitops.md). Checked again at most once a
/// minute with a conditional GET, so a merged change goes live without a deployment or a restart.
///
/// Keeps the last good copy: if storage is down, or a new bundle can't be used, the playbooks already loaded carry
/// on. Only a cold start with no usable copy fails, and then the caller asks the Logic App to retry.
/// </summary>
public sealed class BlobPlaybookSource(Func<HttpClient> http, Uri bundleUrl, string tenantId, TimeSpan refresh, TimeProvider time, ILogger<BlobPlaybookSource> logger)
    : IPlaybookSource, IDisposable
{
    private const string StorageApiVersion = "2023-11-03";
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile Loaded? _loaded;

    private sealed record Loaded(PlaybookSet Set, string? ETag, DateTimeOffset CheckedAt);

    public async Task<PlaybookSet> GetAsync(CancellationToken ct)
    {
        if (Fresh() is { } set)
        {
            return set;
        }

        if (!await _lock.WaitAsync(TimeSpan.Zero, ct).ConfigureAwait(false))
        {
            // Someone else is already checking. Incidents don't wait for storage when there's a copy to use.
            if (_loaded is { } stale)
            {
                return stale.Set;
            }

            await _lock.WaitAsync(ct).ConfigureAwait(false);
        }

        try
        {
            // Another request may have refreshed while this one waited.
            return Fresh() ?? await RefreshAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    private PlaybookSet? Fresh() => _loaded is { } l && time.GetUtcNow() - l.CheckedAt < refresh ? l.Set : null;

    private async Task<PlaybookSet> RefreshAsync(CancellationToken ct)
    {
        var last = _loaded;
        string problem;
        Exception? cause = null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, bundleUrl);
            request.Headers.Add("x-ms-version", StorageApiVersion);
            if (last?.ETag is { } etag)
            {
                request.Headers.TryAddWithoutValidation("If-None-Match", etag);
            }

            using var client = http();
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            switch (response.StatusCode)
            {
                case HttpStatusCode.NotModified when last is not null:
                    return Keep(last.Set, last.ETag);

                case HttpStatusCode.NotFound:
                    // Nothing published yet, or removed on purpose. Either way there are no playbooks to run.
                    if (last is { Set.Playbooks.Count: > 0 })
                    {
                        logger.LogWarning("The playbook bundle is gone, so no JSON playbooks run until it's published again");
                    }

                    return Keep(PlaybookSet.Empty, null);

                case HttpStatusCode.OK when response.Content.Headers.ContentLength is not > PlaybookBundle.MaxBytes:
                    var (tooLarge, json) = await ReadBoundedUtf8Async(response.Content, PlaybookBundle.MaxBytes, ct).ConfigureAwait(false);
                    if (tooLarge)
                    {
                        problem = $"The playbook bundle is over {PlaybookBundle.MaxBytes} bytes.";
                        break;
                    }

                    if (PlaybookBundle.Read(json!, tenantId, out var error) is { } set)
                    {
                        Report(set);
                        return Keep(set, response.Headers.ETag?.ToString());
                    }

                    problem = error!;
                    break;

                case HttpStatusCode.OK:
                    problem = $"The playbook bundle is over {PlaybookBundle.MaxBytes} bytes.";
                    break;

                default:
                    problem = $"Storage returned {(int)response.StatusCode} {response.StatusCode}.";
                    break;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            (problem, cause) = ($"The bundle couldn't be read ({ex.GetType().Name}).", ex);
        }

        if (last is null)
        {
            logger.LogError(cause, "No JSON playbooks available: {Problem}", problem);
            throw cause is null ? new PlaybooksUnavailableException(problem) : new PlaybooksUnavailableException(problem, cause);
        }

        logger.LogError(cause, "Keeping the playbooks from commit {Commit}: {Problem}", last.Set.Commit, problem);
        return Keep(last.Set, last.ETag);
    }

    private PlaybookSet Keep(PlaybookSet set, string? etag)
    {
        _loaded = new Loaded(set, etag, time.GetUtcNow());
        return set;
    }

    private void Report(PlaybookSet set)
    {
        logger.LogInformation("Loaded {Count} JSON playbook(s) from commit {Commit}: {Playbooks}", set.Playbooks.Count, set.Commit,
            string.Join(", ", set.Playbooks.Select(p => $"{p.Definition.Id} ({p.Mode})")));
        foreach (var rejected in set.Rejected)
        {
            // The monitoring alert on this text is in infra/modules/monitoringAlerts.bicep.
            logger.LogError("JSON playbook rejected: {Reason}", rejected);
        }
    }

    private static async Task<(bool TooLarge, string? Text)> ReadBoundedUtf8Async(HttpContent content, int maxBytes, CancellationToken ct)
    {
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read == 0)
            {
                var bytes = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
                if (bytes.StartsWith(Encoding.UTF8.Preamble))
                {
                    bytes = bytes[Encoding.UTF8.Preamble.Length..];
                }

                return (false, Encoding.UTF8.GetString(bytes));
            }

            total += read;
            if (total > maxBytes)
            {
                return (true, null);
            }

            buffer.Write(chunk, 0, read);
        }
    }

    public void Dispose() => _lock.Dispose();
}
