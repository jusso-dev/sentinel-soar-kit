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
        var playbooks = new List<ActivePlaybook>();
        var rejected = new List<string>();
        foreach (var path in Directory.EnumerateFiles(folder, "*.json").Where(p => Path.GetFileName(p) != "catalog.json").Order(StringComparer.Ordinal))
        {
            var read = PlaybookReader.Read(await File.ReadAllTextAsync(path, ct).ConfigureAwait(false));
            if (read.Playbook is { } playbook)
            {
                playbooks.Add(new(playbook, SoarMode.Enforce));
            }
            else
            {
                rejected.Add($"{Path.GetFileName(path)}: {string.Join(" ", read.Errors)}");
                logger.LogError("Playbook {File} rejected: {Errors}", Path.GetFileName(path), string.Join(" ", read.Errors));
            }
        }

        return new PlaybookSet("local", playbooks, rejected);
    }
}
