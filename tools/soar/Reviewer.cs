using System.ComponentModel;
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
        var distinctChanged = changed.Distinct(StringComparer.Ordinal).ToList();
        var changedSet = distinctChanged.ToHashSet(StringComparer.Ordinal);

        foreach (var path in distinctChanged.Where(IsPlaybook).Order(StringComparer.Ordinal))
        {
            Playbook(repo, path, readBase, tester, body, warnings);
        }

        foreach (var client in repo.Clients.Where(c => changedSet.Contains(c.Path)))
        {
            Client(repo, client, readBase(client.Path), body, warnings);
        }

        foreach (var path in distinctChanged.Where(IsRelease).Order(StringComparer.Ordinal))
        {
            Release(repo, path, readBase(path), body, warnings);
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

    private static bool IsSafeSegment(string segment) =>
        segment.Length > 0 && segment is not "." and not ".."
        && !segment.Contains('\\', StringComparison.Ordinal) && !segment.Contains('\0', StringComparison.Ordinal);

    public static bool IsPlaybook(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Contains('\\', StringComparison.Ordinal))
        {
            return false;
        }

        var parts = path.Split('/');
        var file = parts[^1];
        if (!file.EndsWith(".json", StringComparison.Ordinal) || file.Length <= ".json".Length
            || file == PlaybookRepo.CatalogFile || !IsSafeSegment(file))
        {
            return false;
        }

        return parts is ["playbooks", _] || (parts is ["clients", var client, "playbooks", _] && IsSafeSegment(client));
    }

    public static bool IsRelease(string path) =>
        !string.IsNullOrEmpty(path) && !path.Contains('\\', StringComparison.Ordinal)
        && path.Split('/') is ["clients", var client, "release.json"]
        && IsSafeSegment(client) && client != "_template";

    private static void Playbook(PlaybookRepo repo, string path, Func<string, string?> readBase, PlaybookTester tester, StringBuilder body, List<string> warnings)
    {
        var beforeJson = readBase(path);
        var before = beforeJson is { } old ? PlaybookReader.Read(old).Playbook : null;
        var file = repo.All.FirstOrDefault(p => p.Path == path);
        if (file is null)
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"### Removed: {before?.Name ?? path}").AppendLine();
            return;
        }

        var name = file.Playbook?.Name ?? file.Id;
        body.AppendLine(CultureInfo.InvariantCulture, $"### {(beforeJson is null ? "New" : "Changed")} playbook: {name}").AppendLine();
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

        var samples = tester.Samples.ToList();
        var matches = samples.Where(s => playbook.Trigger.Matches(tester.Sample(s))).ToList();
        body.AppendLine(CultureInfo.InvariantCulture, $"Of the {samples.Count} sample incidents, it would run for: {(matches.Count == 0 ? "none" : string.Join(", ", matches))}.").AppendLine();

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

        if (before is not null && AutomaticSteps(playbook).Any())
        {
            if (!TriggerKey(before.Trigger).Equals(TriggerKey(playbook.Trigger), StringComparison.Ordinal))
            {
                warnings.Add($"**{name}** has automatic actions and its trigger changed. Check which incidents it now matches.");
            }

            if (!LookupsKey(before.Lookups).Equals(LookupsKey(playbook.Lookups), StringComparison.Ordinal))
            {
                warnings.Add($"**{name}** has automatic actions and a lookup query changed. Check what data its conditions now read.");
            }
        }
    }

    private static IEnumerable<PlaybookStep> AutomaticSteps(PlaybookDefinition? p) => (p?.Steps ?? []).Where(s => s.Approval == StepApproval.Automatic
        && PlaybookActions.TryGet(s.Do, out var a) && !a.NotifyOnly && (s.To.Scope != FactScope.Incident || s.Do == ActionNames.CloseIncident));

    private static string TriggerKey(PlaybookTrigger t) => string.Join("\n", Explainer.Trigger(t));

    private static string LookupsKey(IReadOnlyList<PlaybookLookup> lookups) =>
        string.Join("\n---\n", lookups.OrderBy(l => l.Name, StringComparer.Ordinal)
            .Select(l => $"{l.Name}|{l.Source}|{l.Lookback.TotalMinutes}|{l.Query.Trim()}"));

    /// <summary>
    /// Automatic actions that change something and weren't automatic before, or whose target or condition isn't the same.
    /// Closing an incident counts: it hides everything on it. Whether a changed condition is looser is for the person reading.
    /// </summary>
    private static IEnumerable<(string Action, bool ConditionChanged)> NewlyAutomatic(PlaybookDefinition? before, PlaybookDefinition after)
    {
        static string? When(PlaybookStep s) => s.When is null ? null : Explainer.Condition(s.When, top: true);
        var earlier = AutomaticSteps(before).ToList();
        return AutomaticSteps(after)
            .Where(s => !earlier.Any(e => e.Do == s.Do && e.To.Name == s.To.Name && (e.When is null || When(e) == When(s))))
            .Select(s => (s.Do, s.When is not null && earlier.Any(e => e.Do == s.Do && e.To.Name == s.To.Name)))
            .Distinct();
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

        var currentJson = client.Json.Length > 0 ? client.Json
            : PlaybookRepo.TryReadTextSafe(Path.Combine(repo.Root, client.Path), out var read, out _) ? read : "";
        foreach (var key in ChangedSettings(oldJson, currentJson))
        {
            lines.Add($"Setting `{key}` changed");
            if (key is "protectedIdentities" or "protectedDevices" or "allowlist" or "approvals" or "fanOut" or "callers" or "pilot" or "actions" or "noiseReduction")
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

    private static void Release(PlaybookRepo repo, string path, string? oldJson, StringBuilder body, List<string> warnings)
    {
        var client = path.Split('/')[1];
        var clientsRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(repo.Root, "clients"))) + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(repo.Root, path));
        if (!full.StartsWith(clientsRoot, StringComparison.Ordinal) || !File.Exists(full))
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"### Removed release file: {client}").AppendLine();
            return;
        }

        body.AppendLine(CultureInfo.InvariantCulture, $"### {(oldJson is null ? "New release" : "Release")}: {client}").AppendLine();
        if (!PlaybookRepo.TryReadTextSafe(full, out var afterJson, out var readError))
        {
            body.AppendLine(CultureInfo.InvariantCulture, $"The release file couldn't be read: {readError}").AppendLine();
            return;
        }

        JsonObject? before = null;
        if (oldJson is not null)
        {
            try
            {
                before = JsonNode.Parse(oldJson) as JsonObject;
            }
            catch (System.Text.Json.JsonException)
            {
                before = null;
            }
        }

        JsonNode? parsedAfter;
        try
        {
            parsedAfter = JsonNode.Parse(afterJson);
        }
        catch (System.Text.Json.JsonException)
        {
            body.AppendLine("The release file isn't valid JSON.").AppendLine();
            return;
        }

        if (parsedAfter is not JsonObject after)
        {
            body.AppendLine("The release file is empty or isn't a JSON object.").AppendLine();
            return;
        }

        var lines = new List<string>();
        var beforeEnvs = before?["environments"] as JsonObject;
        var afterEnvs = after["environments"] as JsonObject;
        foreach (var env in (beforeEnvs?.Select(p => p.Key) ?? []).Concat(afterEnvs?.Select(p => p.Key) ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var was = TryString((beforeEnvs?[env] as JsonObject)?["version"]) ?? "";
            var now = TryString((afterEnvs?[env] as JsonObject)?["version"]) ?? "";
            if (!string.Equals(was, now, StringComparison.Ordinal))
            {
                lines.Add($"Environment `{env}`: {(string.IsNullOrEmpty(was) ? "(unset)" : was)} → **{(string.IsNullOrEmpty(now) ? "(unset)" : now)}**");
                if (TryMajor(was, out var oldMajor) && TryMajor(now, out var newMajor) && newMajor > oldMajor)
                {
                    warnings.Add($"**{client}** `{env}` jumps a major version ({was} → {now}). Read the release notes before approving.");
                }
            }
        }

        var beforeUpdates = before?["updates"] as JsonObject;
        var afterUpdates = after["updates"] as JsonObject;
        foreach (var key in (beforeUpdates?.Select(p => p.Key) ?? []).Concat(afterUpdates?.Select(p => p.Key) ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            if (JsonNode.DeepEquals(beforeUpdates?[key], afterUpdates?[key]))
            {
                continue;
            }

            var was = beforeUpdates?[key]?.ToJsonString() ?? "(unset)";
            var now = afterUpdates?[key]?.ToJsonString() ?? "(unset)";
            lines.Add($"Update setting `{key}`: {was} → **{now}**");
            var nowText = TryString(afterUpdates?[key]);
            if (key == "merge" && string.Equals(nowText, "automatic", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"**{client}** sets automatic update PRs to merge without review (`updates.merge: automatic`).");
            }
            else if (key == "allow" && string.Equals(nowText, "major", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"**{client}** allows automatic major version updates (`updates.allow: major`).");
            }
        }

        body.AppendLine(lines.Count == 0 ? "No release or update policy changes." : string.Join("\n", lines.Select(l => $"- {l}"))).AppendLine();
    }

    private static string? TryString(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static bool TryMajor(string version, out int major)
    {
        major = 0;
        if (!version.StartsWith('v'))
        {
            return false;
        }

        var dot = version.IndexOf('.', StringComparison.Ordinal);
        return dot > 1 && int.TryParse(version.AsSpan(1, dot - 1), NumberStyles.None, CultureInfo.InvariantCulture, out major);
    }

    private static List<string> ChangedSettings(string? before, string after)
    {
        if (before is null || string.IsNullOrWhiteSpace(after))
        {
            return [];
        }

        try
        {
            if (JsonNode.Parse(before) is not JsonObject a || JsonNode.Parse(after) is not JsonObject b)
            {
                return [];
            }

            return a.Select(p => p.Key).Concat(b.Select(p => p.Key)).Distinct(StringComparer.Ordinal)
                .Where(k => k is not ("$schema" or "mode" or "playbooks") && !JsonNode.DeepEquals(a[k], b[k])).Order(StringComparer.Ordinal).ToList();
        }
        catch (System.Text.Json.JsonException)
        {
            return [];
        }
    }

    // ----- git -----

    internal static void ValidateGitRef(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-')
            || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            || value.Contains("..", StringComparison.Ordinal) || value.Contains(':', StringComparison.Ordinal))
        {
            throw new CliException($"Invalid git {name}: \"{value}\".");
        }
    }

    public static IReadOnlyList<string> ChangedFiles(string root, string baseRef)
    {
        ValidateGitRef(baseRef, "base ref");
        return [.. Git(root, "-c", "core.quotepath=false", "diff", "--name-only", $"{baseRef}...HEAD", "--", "playbooks", "clients")!
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)];
    }

    /// <summary>The commit the branch started from, so changes made on main since don't show up as this pull request's.</summary>
    public static string MergeBase(string root, string baseRef)
    {
        ValidateGitRef(baseRef, "base ref");
        return Git(root, "merge-base", baseRef, "HEAD")!.Trim();
    }

    public static string? FileAt(string root, string commit, string path)
    {
        ValidateGitRef(commit, "commit");
        if (string.IsNullOrWhiteSpace(path) || path.StartsWith('-') || path.Any(char.IsControl))
        {
            throw new CliException($"Invalid git path: \"{path}\".");
        }

        return Git(root, allowFailure: true, "show", $"{commit}:{path}");
    }

    private static string? Git(string root, params string[] args) => Git(root, allowFailure: false, args);

    private static string? Git(string root, bool allowFailure, params string[] args)
    {
        var start = new ProcessStartInfo("git") { WorkingDirectory = root, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var a in args)
        {
            start.ArgumentList.Add(a);
        }

        Process? process;
        try
        {
            process = Process.Start(start);
        }
        catch (Win32Exception)
        {
            throw new CliException("git isn't installed.");
        }

        using (process)
        {
            if (process is null)
            {
                throw new CliException("git isn't installed.");
            }

            var error = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 ? output : allowFailure ? null : throw new CliException($"git {args[0]} failed: {error.GetAwaiter().GetResult().Trim()}");
        }
    }
}
