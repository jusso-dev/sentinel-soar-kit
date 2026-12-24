using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>
/// The pull request comment: what changed, in plain English, for a reviewer who doesn't read JSON. Compares the
/// checkout with a base commit.
/// </summary>
internal static class Reviewer
{
    public const string Marker = "<!-- soar-review -->";

    /// <param name="readBase">Reads a file at the base commit, or null when it wasn't there.</param>
    public static string Review(PlaybookRepo repo, IReadOnlyList<string> changed, Func<string, string?> readBase, PlaybookTester tester)
    {
        var sb = new StringBuilder().AppendLine(Marker).AppendLine("## What this pull request changes").AppendLine();
        var warnings = new List<string>();
        var body = new StringBuilder();

        foreach (var path in changed.Where(IsPlaybook).Order(StringComparer.Ordinal))
        {
            Playbook(repo, path, readBase, tester, body, warnings);
        }

        foreach (var client in repo.Clients.Where(c => changed.Contains(c.Path)))
        {
            Client(repo, client, readBase(client.Path), body, warnings);
        }

        if (body.Length == 0)
        {
            return sb.AppendLine("No playbooks or client settings.").ToString();
        }

        if (warnings.Count > 0)
        {
            sb.AppendLine("### Check these before approving").AppendLine();
            foreach (var w in warnings.Distinct(StringComparer.Ordinal))
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- ⚠️ {w}");
            }

            sb.AppendLine();
        }

        return sb.Append(body).ToString();
    }

    public static bool IsPlaybook(string path)
    {
        var parts = path.Split('/');
        return path.EndsWith(".json", StringComparison.Ordinal) && parts[^1] != PlaybookRepo.CatalogFile
            && (parts is ["playbooks", _] || parts is ["clients", _, "playbooks", _]);
    }

    private static void Playbook(PlaybookRepo repo, string path, Func<string, string?> readBase, PlaybookTester tester, StringBuilder body, List<string> warnings)
    {
        var before = readBase(path) is { } old ? PlaybookReader.Read(old).Playbook : null;
        var file = repo.All.FirstOrDefault(p => p.Path == path);
        if (file is null)
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"### Removed: {before?.Name ?? path}").AppendLine();
            return;
        }

        var name = file.Playbook?.Name ?? file.Id;
        body.AppendLine(CultureInfo.InvariantCulture, $"### {(readBase(path) is null ? "New" : "Changed")} playbook: {name}").AppendLine();
        if (file.Playbook is not { } playbook)
        {
            body.AppendLine("It has mistakes, so it can't be used yet:").AppendLine();
            foreach (var i in file.Issues.Where(i => !i.IsWarning))
            {
                body.AppendLine(CultureInfo.InvariantCulture, $"- {i}");
            }

            body.AppendLine();
            return;
        }

        var clients = repo.Clients.Where(c => c.Playbooks.TryGetValue(file.Id, out var m) && m != SoarMode.Off && repo.For(c, file.Id)?.Path == path).ToList();
        body.AppendLine(clients.Count == 0 ? "No client runs it yet." : $"Runs for: {string.Join(", ", clients.Select(c => $"**{c.Name}** ({ModePolicy.Cap(c.Mode, c.Playbooks[file.Id])})"))}.").AppendLine();

        body.AppendLine(Explainer.Explain(playbook));

        var results = playbook.Tests.Select(t => tester.Run(playbook, t)).ToList();
        body.AppendLine(results.Count == 0 ? "**Tests**: none." : $"**Tests**: {results.Count(r => r.Passed)} of {results.Count} pass.").AppendLine();
        foreach (var r in results.Where(r => !r.Passed))
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"- ❌ {r.Test}: {string.Join(" ", r.Problems)}");
        }

        var matches = tester.Samples.Where(s => playbook.Trigger.Matches(tester.Sample(s))).ToList();
        body.AppendLine(CultureInfo.InvariantCulture, $"Of the {tester.Samples.Count()} sample incidents, it would run for: {(matches.Count == 0 ? "none" : string.Join(", ", matches))}.").AppendLine();

        var live = clients.Where(c => ModePolicy.Cap(c.Mode, c.Playbooks[file.Id]) == SoarMode.Enforce).Select(c => c.Name).ToList();
        if (live.Count > 0)
        {
            warnings.Add($"**{name}** is live (Enforce) for {string.Join(", ", live)}, so this takes effect there as soon as it's merged and approved.");
        }

        if (playbook.Trigger.EveryIncident)
        {
            warnings.Add($"**{name}** runs on every incident.");
        }

        foreach (var (action, changed) in NewlyAutomatic(before, playbook))
        {
            warnings.Add(changed
                ? $"**{name}** does `{action}` without asking anyone, and when it does has changed. Check the new condition."
                : $"**{name}** now does `{action}` without asking anyone.");
        }
    }

    /// <summary>
    /// Automatic actions that change something and weren't automatic before, or whose condition isn't the same. Closing an
    /// incident counts: it hides everything on it. Whether a changed condition is looser is for the person reading.
    /// </summary>
    private static IEnumerable<(string Action, bool ConditionChanged)> NewlyAutomatic(PlaybookDefinition? before, PlaybookDefinition after)
    {
        static IEnumerable<PlaybookStep> Automatic(PlaybookDefinition? p) => (p?.Steps ?? []).Where(s => s.Approval == StepApproval.Automatic
            && PlaybookActions.TryGet(s.Do, out var a) && !a.NotifyOnly && (s.To.Scope != FactScope.Incident || s.Do == ActionNames.CloseIncident));
        static string? When(PlaybookStep s) => s.When is null ? null : Explainer.Condition(s.When, top: true);
        var earlier = Automatic(before).ToList();
        return Automatic(after).Where(s => !earlier.Any(e => e.Do == s.Do && (e.When is null || When(e) == When(s))))
            .Select(s => (s.Do, s.When is not null && earlier.Any(e => e.Do == s.Do))).Distinct();
    }

    private static void Client(PlaybookRepo repo, ClientFile client, string? oldJson, StringBuilder body, List<string> warnings)
    {
        body.AppendLine(CultureInfo.InvariantCulture, $"### {(oldJson is null ? "New client" : "Client")}: {client.Name}").AppendLine();
        var old = oldJson is null ? null : PlaybookRepo.ParseClient(client.Path, client.Name, oldJson, [.. client.Own], [.. repo.Library]);
        var lines = new List<string>();

        if (old is null || old.Mode != client.Mode)
        {
            lines.Add($"Mode: {(old is null ? "" : $"{old.Mode} → ")}**{client.Mode}**");
            if (client.Mode > (old?.Mode ?? SoarMode.DryRun))
            {
                warnings.Add($"**{client.Name}** goes from {old?.Mode ?? SoarMode.DryRun} to {client.Mode}. This applies to everything the kit does there, not just JSON playbooks.");
            }
        }

        foreach (var id in client.Playbooks.Keys.Concat(old?.Playbooks.Keys ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var was = old is not null && old.Playbooks.TryGetValue(id, out var a) ? a : SoarMode.Off;
            var now = client.Playbooks.TryGetValue(id, out var b) ? b : SoarMode.Off;
            if (was == now)
            {
                continue;
            }

            lines.Add($"Playbook {repo.For(client, id)?.Playbook?.Name ?? id}: {was} → **{now}**{(now > client.Mode ? $" (runs as {client.Mode}, because the client is in {client.Mode})" : "")}");
            if (now == SoarMode.Enforce && was < SoarMode.DryRun)
            {
                warnings.Add($"**{client.Name}**: {id} goes straight to Enforce. Run it in DryRun first and read what it would have done.");
            }
        }

        foreach (var key in ChangedSettings(oldJson, File.ReadAllText(Path.Combine(repo.Root, client.Path))))
        {
            lines.Add($"Setting `{key}` changed");
            if (key is "protectedIdentities" or "protectedDevices" or "allowlist" or "approvals" or "fanOut" or "callers")
            {
                warnings.Add($"**{client.Name}**: `{key}` changed. It's one of the kit's safety settings, so read the diff.");
            }
        }

        body.AppendLine(lines.Count == 0 ? "No change in what runs." : string.Join("\n", lines.Select(l => $"- {l}"))).AppendLine();
        foreach (var i in client.Issues)
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"- {(i.IsWarning ? "" : "❌ ")}{i}");
        }
    }

    private static List<string> ChangedSettings(string? before, string after)
    {
        if (before is null)
        {
            return [];
        }

        try
        {
            var (a, b) = (JsonNode.Parse(before)!.AsObject(), JsonNode.Parse(after)!.AsObject());
            return a.Select(p => p.Key).Concat(b.Select(p => p.Key)).Distinct(StringComparer.Ordinal)
                .Where(k => k is not ("$schema" or "mode" or "playbooks") && !JsonNode.DeepEquals(a[k], b[k])).Order(StringComparer.Ordinal).ToList();
        }
        catch (System.Text.Json.JsonException)
        {
            return [];
        }
    }

    // ----- git -----

    public static IReadOnlyList<string> ChangedFiles(string root, string baseRef) =>
        [.. Git(root, "diff", "--name-only", $"{baseRef}...HEAD", "--", "playbooks", "clients")!.Split('\n', StringSplitOptions.RemoveEmptyEntries)];

    /// <summary>The commit the branch started from, so changes made on main since don't show up as this pull request's.</summary>
    public static string MergeBase(string root, string baseRef) => Git(root, "merge-base", baseRef, "HEAD")!.Trim();

    public static string? FileAt(string root, string commit, string path) => Git(root, allowFailure: true, "show", $"{commit}:{path}");

    private static string? Git(string root, params string[] args) => Git(root, allowFailure: false, args);

    private static string? Git(string root, bool allowFailure, params string[] args)
    {
        var start = new ProcessStartInfo("git") { WorkingDirectory = root, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var a in args)
        {
            start.ArgumentList.Add(a);
        }

        using var process = Process.Start(start) ?? throw new CliException("git isn't installed.");
        var error = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0 ? output : allowFailure ? null : throw new CliException($"git {args[0]} failed: {error.GetAwaiter().GetResult().Trim()}");
    }
}
