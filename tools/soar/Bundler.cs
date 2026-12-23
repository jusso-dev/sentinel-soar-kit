using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>
/// Builds the one file a client's responder reads (<see cref="PlaybookBundle"/>). The same commit always gives the same
/// bytes, so a sync can tell whether anything changed.
/// </summary>
internal static class Bundler
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, NewLine = "\n" };

    public static string Build(PlaybookRepo repo, string clientName, string commit)
    {
        var client = repo.Clients.FirstOrDefault(c => c.Name == clientName)
            ?? throw new CliException($"There's no clients/{clientName}/soar.config.json.");
        var problems = client.Issues.Where(i => !i.IsWarning).Select(i => $"{client.Path}: {i}").ToList();

        var playbooks = new JsonArray();
        foreach (var (id, mode) in client.Playbooks.Where(p => p.Value != SoarMode.Off).OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            if (repo.For(client, id) is not { } file)
            {
                continue; // Already in client.Issues.
            }

            if (file.Playbook is null)
            {
                problems.AddRange(file.Issues.Where(i => !i.IsWarning).Select(i => $"{file.Path}: {i}"));
                continue;
            }

            var definition = JsonNode.Parse(file.Json)!.AsObject();
            // Only CI needs these.
            definition.Remove("$schema");
            definition.Remove("tests");
            playbooks.Add(new JsonObject { ["mode"] = mode.ToString(), ["definition"] = definition });
        }

        if (problems.Count > 0)
        {
            throw new CliException("Not building a bundle, because:\n  " + string.Join("\n  ", problems));
        }

        var json = new JsonObject
        {
            ["formatVersion"] = PlaybookBundle.FormatVersion,
            ["client"] = client.Name,
            ["tenantId"] = client.TenantId,
            ["commit"] = commit,
            ["playbooks"] = playbooks,
        }.ToJsonString(Options) + "\n";

        // Read it back the way the responder will. A bundle that would be refused must never be published.
        var read = PlaybookBundle.Read(json, client.TenantId, out var error);
        return read is null ? throw new CliException($"The bundle would be refused: {error}")
            : read.Rejected.Count > 0 ? throw new CliException($"The bundle would be partly refused: {string.Join(" ", read.Rejected)}")
            : json;
    }
}
