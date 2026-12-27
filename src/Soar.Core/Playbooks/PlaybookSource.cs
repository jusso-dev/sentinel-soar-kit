using System.Text;
using System.Text.Json;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Playbooks;

/// <summary>A playbook and the mode this client runs it in.</summary>
public sealed record ActivePlaybook(PlaybookDefinition Definition, SoarMode Mode);

/// <summary>The playbooks this client has switched on, from one Git commit.</summary>
/// <param name="Rejected">Playbooks in the bundle that this release can't run, with the reason. They're left out, the rest still run.</param>
public sealed record PlaybookSet(string Commit, IReadOnlyList<ActivePlaybook> Playbooks, IReadOnlyList<string> Rejected)
{
    public static PlaybookSet Empty { get; } = new("none", [], []);

    public ActivePlaybook? Find(string id) => Playbooks.FirstOrDefault(p => p.Definition.Id == id);
}

/// <summary>Where the responder gets its JSON playbooks.</summary>
public interface IPlaybookSource
{
    /// <summary>Throws <see cref="PlaybooksUnavailableException"/> only when there's no usable copy at all.</summary>
    Task<PlaybookSet> GetAsync(CancellationToken ct);
}

/// <summary>No playbooks could be loaded, now or earlier. The caller should ask for a retry rather than act as if there were none.</summary>
public sealed class PlaybooksUnavailableException : Exception
{
    public PlaybooksUnavailableException()
    {
    }

    public PlaybooksUnavailableException(string message)
        : base(message)
    {
    }

    public PlaybooksUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class StaticPlaybookSource(PlaybookSet set) : IPlaybookSource
{
    public PlaybookSet Current { get; set; } = set;
    public Task<PlaybookSet> GetAsync(CancellationToken ct) => Task.FromResult(Current);
}

/// <summary>
/// The file GitOps puts in the client's storage account: every playbook the client has switched on, with its mode.
/// Built by <c>soar bundle</c>, read here.
/// </summary>
public static class PlaybookBundle
{
    public const int FormatVersion = 1;
    public const int MaxBytes = 2 * 1024 * 1024;

    /// <summary>
    /// Reads a bundle. Returns null and an error when the whole file is unusable (not JSON, another tenant's, a newer
    /// format). One bad playbook doesn't stop the others.
    /// </summary>
    public static PlaybookSet? Read(string json, string tenantId, out string? error)
    {
        error = null;
        if (json is null)
        {
            error = "The playbook bundle is empty.";
            return null;
        }

        if (json.Length > MaxBytes || Encoding.UTF8.GetByteCount(json) > MaxBytes)
        {
            error = $"The playbook bundle is larger than {MaxBytes} bytes.";
            return null;
        }

        if (string.IsNullOrWhiteSpace(json))
        {
            error = "The playbook bundle is empty.";
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 40, AllowDuplicateProperties = false });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("formatVersion", out var version) || !version.TryGetInt32(out var v) || v != FormatVersion)
            {
                error = $"The playbook bundle isn't format {FormatVersion}. Update this client's release of the kit.";
                return null;
            }

            // A bundle for one client must never run in another's tenant.
            if (!EntityValidator.IsGuid(tenantId) || !string.Equals(String(root, "tenantId"), tenantId, StringComparison.OrdinalIgnoreCase))
            {
                error = "The playbook bundle is for a different tenant.";
                return null;
            }

            if (!root.TryGetProperty("playbooks", out var items) || items.ValueKind != JsonValueKind.Array)
            {
                error = "The playbook bundle has no list of playbooks.";
                return null;
            }

            var playbooks = new List<ActivePlaybook>();
            var rejected = new List<string>();
            foreach (var item in items.EnumerateArray())
            {
                var modeName = String(item, "mode");
                if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("definition", out var definition)
                    || string.IsNullOrEmpty(modeName) || !char.IsAsciiLetter(modeName[0])
                    || !Enum.TryParse<SoarMode>(modeName, ignoreCase: false, out var mode) || !Enum.IsDefined(mode))
                {
                    rejected.Add("An entry has no definition or no valid mode.");
                    continue;
                }

                var read = PlaybookReader.Read(definition);
                if (read.Playbook is not { } playbook)
                {
                    rejected.Add($"{String(definition, "id") ?? "?"}: {string.Join(" ", read.Errors.Take(3))}");
                }
                else if (playbooks.Any(p => p.Definition.Id == playbook.Id))
                {
                    rejected.Add($"{playbook.Id}: it's in the bundle twice.");
                }
                else if (mode != SoarMode.Off)
                {
                    playbooks.Add(new(playbook, mode));
                }
            }

            var commit = String(root, "commit")?.Trim();
            return new PlaybookSet(string.IsNullOrEmpty(commit) ? "unknown" : commit, playbooks, rejected);
        }
        catch (JsonException ex)
        {
            error = $"The playbook bundle isn't valid JSON: {ex.Message}";
            return null;
        }
    }

    private static string? String(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
