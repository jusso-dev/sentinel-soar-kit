using System.Text;
using Microsoft.Extensions.Logging;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Responder.Local;

/// <summary>
/// Local development only: every playbook in a folder (<c>Soar__Clients__PlaybooksFolder</c>), read fresh each time so an
/// edit shows up on the next replay. The client's mode is the only cap.
/// </summary>
internal sealed class FolderPlaybookSource(string folder, ILogger<FolderPlaybookSource> logger) : IPlaybookSource
{
    public async Task<PlaybookSet> GetAsync(CancellationToken ct)
    {
        if (!Directory.Exists(folder))
        {
            throw new PlaybooksUnavailableException($"Playbooks folder '{folder}' does not exist.", new DirectoryNotFoundException(folder));
        }

        var playbooks = new List<ActivePlaybook>();
        var rejected = new List<string>();
        var files = Directory.EnumerateFiles(folder, "*.json")
            .Where(p => !string.Equals(Path.GetFileName(p), "catalog.json", StringComparison.OrdinalIgnoreCase))
            .Order(StringComparer.Ordinal);

        foreach (var path in files)
        {
            var fileName = Path.GetFileName(path);
            string json;
            try
            {
                var (tooLarge, text) = await ReadBoundedUtf8Async(path, PlaybookBundle.MaxBytes, ct).ConfigureAwait(false);
                if (tooLarge)
                {
                    rejected.Add($"{fileName}: exceeds {PlaybookBundle.MaxBytes} bytes.");
                    logger.LogError("Playbook {File} rejected: exceeds {MaxBytes} bytes", fileName, PlaybookBundle.MaxBytes);
                    continue;
                }

                json = text!;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                rejected.Add($"{fileName}: couldn't be read ({ex.GetType().Name}).");
                logger.LogError(ex, "Playbook {File} rejected: couldn't be read", fileName);
                continue;
            }

            var read = PlaybookReader.Read(json);
            if (read.Playbook is not { } playbook)
            {
                rejected.Add($"{fileName}: {string.Join(" ", read.Errors)}");
                logger.LogError("Playbook {File} rejected: {Errors}", fileName, string.Join(" ", read.Errors));
            }
            else if (playbooks.Any(p => string.Equals(p.Definition.Id, playbook.Id, StringComparison.OrdinalIgnoreCase)))
            {
                rejected.Add($"{fileName}: duplicate playbook id \"{playbook.Id}\".");
                logger.LogError("Playbook {File} rejected: duplicate playbook id {PlaybookId}", fileName, playbook.Id);
            }
            else
            {
                playbooks.Add(new(playbook, SoarMode.Enforce));
            }
        }

        return new PlaybookSet("local", playbooks, rejected);
    }

    private static async Task<(bool TooLarge, string? Text)> ReadBoundedUtf8Async(string path, int maxBytes, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
        if (stream.CanSeek && stream.Length > maxBytes)
        {
            return (true, null);
        }

        using var buffer = new MemoryStream(stream.CanSeek ? (int)Math.Min(stream.Length, 64 * 1024) : 4096);
        var chunk = new byte[16 * 1024];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read == 0)
            {
                // Some Windows editors save a byte order mark, which the JSON reader refuses.
                var bytes = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
                return (false, Encoding.UTF8.GetString(bytes.StartsWith(Encoding.UTF8.Preamble) ? bytes[Encoding.UTF8.Preamble.Length..] : bytes));
            }

            total += read;
            if (total > maxBytes)
            {
                return (true, null);
            }

            buffer.Write(chunk, 0, read);
        }
    }
}
