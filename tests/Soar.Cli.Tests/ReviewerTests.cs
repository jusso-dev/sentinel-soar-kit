using System.Diagnostics;

namespace Soar.Cli.Tests;

public sealed class ReviewerTests : IDisposable
{
    private const string Tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
    private readonly string _root = Directory.CreateTempSubdirectory("soar-review-").FullName;

    private static string Playbook(string id, string trigger = """{ "alertNameContains": ["travel"] }""", string steps = """{ "do": "revoke-sessions" }""", string tests = "") =>
        $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{id}}", "description": "D", "owner": "O", "trigger": {{trigger}}, "steps": [ {{steps}} ]{{tests}} }""";

    private static string Client(string playbooks, string mode = "DryRun", string extra = "") =>
        $$"""{ "client": "acme", "tenantId": "{{Tenant}}", "mode": "{{mode}}", "playbooks": { {{playbooks}} }{{extra}} }""";

    private PlaybookRepo SetupRepo(Dictionary<string, string> files)
    {
        Directory.CreateDirectory(Path.Combine(_root, "playbooks"));
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(_root, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }

        return PlaybookRepo.Load(_root);
    }

    [Theory]
    [InlineData("playbooks/a.json", true)]
    [InlineData("clients/acme/playbooks/a.json", true)]
    [InlineData("playbooks/catalog.json", false)]
    [InlineData("playbooks/.json", false)]
    [InlineData("playbooks/../a.json", false)]
    [InlineData("clients/../playbooks/a.json", false)]
    [InlineData("clients/./playbooks/a.json", false)]
    [InlineData("clients//playbooks/a.json", false)]
    [InlineData("playbooks\\a.json", false)]
    [InlineData("", false)]
    public void IsPlaybook_rejects_traversal_and_malformed_paths(string path, bool expected) =>
        Assert.Equal(expected, Reviewer.IsPlaybook(path));

    [Theory]
    [InlineData("clients/acme/release.json", true)]
    [InlineData("clients/_template/release.json", false)]
    [InlineData("clients/../release.json", false)]
    [InlineData("clients/./release.json", false)]
    [InlineData("clients//release.json", false)]
    [InlineData("clients\\acme\\release.json", false)]
    [InlineData("release.json", false)]
    public void IsRelease_rejects_template_and_traversal_paths(string path, bool expected) =>
        Assert.Equal(expected, Reviewer.IsRelease(path));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("-a")]
    [InlineData("--output=/tmp/x")]
    [InlineData("--all")]
    [InlineData("main..HEAD")]
    [InlineData("main:file")]
    [InlineData("main HEAD")]
    [InlineData("main\nHEAD")]
    public void ValidateGitRef_rejects_flag_injection_and_invalid_refs(string badRef)
    {
        Assert.Throws<CliException>(() => Reviewer.ValidateGitRef(badRef, "base ref"));
        Assert.Throws<CliException>(() => Reviewer.MergeBase(_root, badRef));
        Assert.Throws<CliException>(() => Reviewer.ChangedFiles(_root, badRef));
        Assert.Throws<CliException>(() => Reviewer.FileAt(_root, badRef, "playbooks/a.json"));
    }

    [Fact]
    public void FileAt_rejects_invalid_paths()
    {
        Assert.Throws<CliException>(() => Reviewer.FileAt(_root, "HEAD", ""));
        Assert.Throws<CliException>(() => Reviewer.FileAt(_root, "HEAD", "--flag"));
        Assert.Throws<CliException>(() => Reviewer.FileAt(_root, "HEAD", "a\nb"));
    }

    /// <summary>A client's own copy hides the library's, in both directions, and nothing else would say so.</summary>
    [Theory]
    [InlineData("Enforce", true)]
    [InlineData("Off", false)] // it doesn't run there, so it makes no difference
    public void Review_says_when_a_clients_own_copy_stands_in_the_way(string mode, bool says)
    {
        const string Library = "playbooks/a-a.json", Own = "clients/acme/playbooks/a-a.json";
        var client = Client($$"""  "a-a": "{{mode}}" """, "Enforce");
        var repo = SetupRepo(new() { [Library] = Playbook("a-a", """{ "alertNameContains": ["travel", "new name"] }"""), [Own] = Playbook("a-a"), ["clients/acme/soar.config.json"] = client });

        var changed = Reviewer.Review(repo, [Library], _ => Playbook("a-a"), new PlaybookTester(_root));
        Assert.Equal(says, changed.Contains("acme runs its own copy in `clients/<client>/playbooks/a-a.json`", StringComparison.Ordinal));
        // Changing the client's copy is an ordinary change.
        Assert.DoesNotContain("own copy", Reviewer.Review(repo, [Own], _ => Playbook("a-a"), new PlaybookTester(_root)), StringComparison.Ordinal);

        File.Delete(Path.Combine(_root, Own));
        var removed = Reviewer.Review(PlaybookRepo.Load(_root), [Own], _ => Playbook("a-a"), new PlaybookTester(_root));
        Assert.Equal(says, removed.Contains("**acme** loses its own copy of `a-a` and runs the library's instead (Enforce)", StringComparison.Ordinal));
    }

    [Fact]
    public void Review_handles_no_relevant_changes_and_every_incident_warning_and_failing_tests()
    {
        var repo = SetupRepo(new() { ["playbooks/a-a.json"] = Playbook("a-a") });
        var empty = Reviewer.Review(repo, ["docs/readme.md"], _ => null, new PlaybookTester(_root));
        Assert.Contains("No playbooks or client settings.", empty, StringComparison.Ordinal);

        var everyRepo = SetupRepo(new()
        {
            ["playbooks/all.json"] = Playbook("all", """{ "everyIncident": true }""",
                tests: """, "tests": [ { "name": "bad", "incident": { "alertName": "x", "accounts": ["a@contoso.com"] }, "expect": { "automatic": [] } } ]"""),
        });
        var text = Reviewer.Review(everyRepo, ["playbooks/all.json", "playbooks/all.json"], _ => null, new PlaybookTester(_root));
        Assert.Contains("runs on every incident", text, StringComparison.Ordinal);
        Assert.Contains("0 of 1 pass", text, StringComparison.Ordinal);
        Assert.Contains("❌ bad:", text, StringComparison.Ordinal);
        // Duplicate changed path should not emit duplicate sections.
        Assert.Equal(1, text.Split("### New playbook: all", StringSplitOptions.None).Length - 1);
    }

    [Fact]
    public void Review_says_what_changed_inside_a_setting_and_warns_when_something_is_switched_off()
    {
        const string Path = "clients/acme/soar.config.json";
        static string With(string mode, string rest) => $$"""{ "client": "acme", "tenantId": "11111111-1111-1111-1111-111111111111", "mode": "{{mode}}", {{rest}} }""";
        var before = With("Enforce", """
            "quickWins": { "phishing": true }, "approvals": { "defaultTimeout": "04:00:00" }, "allowlist": { "domains": ["a.example", "b.example"] },
            "deployment": { "breakGlassAccounts": ["bg1@contoso.com", "bg2@contoso.com"] }
            """);
        var repo = SetupRepo(new()
        {
            [Path] = With("Off", """
                "quickWins": { "phishing": false, "inboxRules": false, "weeklyReport": true }, "approvals": { "defaultTimeout": "`08:00:00`\n# x" }, "allowlist": { "domains": ["b.example", "c.example"] },
                "deployment": { "breakGlassAccounts": ["bg1@contoso.com"] }
                """),
        });

        var text = Reviewer.Review(repo, [Path], _ => before, new PlaybookTester(_root)).ReplaceLineEndings("\n");

        Assert.Contains("goes from Enforce to Off, so the kit stops responding there altogether.", text, StringComparison.Ordinal);
        Assert.Contains("quick win `phishing` is switched off", text, StringComparison.Ordinal);
        // Not mentioned before, and that means it was on.
        Assert.Contains("quick win `inboxRules` is switched off", text, StringComparison.Ordinal);
        Assert.DoesNotContain("quick win `weeklyReport`", text, StringComparison.Ordinal);
        Assert.Contains("  - `phishing`: `true` → `false`\n", text, StringComparison.Ordinal);
        Assert.Contains("  - `domains`: added `c.example`; **removed** `a.example`\n", text, StringComparison.Ordinal);
        Assert.Contains("  - `breakGlassAccounts`: **removed** `bg2@contoso.com`\n", text, StringComparison.Ordinal);
        Assert.Contains("`deployment` changed. It's one of the kit's safety settings", text, StringComparison.Ordinal);
        // A value can't close its code span or start a heading.
        Assert.Contains("  - `defaultTimeout`: `04:00:00` → `08:00:00 # x`\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_mentions_every_file_of_a_client()
    {
        const string Params = "clients/acme/params.prod.bicepparam";
        var repo = SetupRepo(new() { [Params] = "param deployLocks = false\nparam tier = 'none'\n", ["clients/acme/notes.md"] = "x", ["clients/new/params.pilot.bicepparam"] = "param tier = 'strict'" });
        var text = Reviewer.Review(repo, [Params, "clients/acme/notes.md", "clients/old/soar.config.json", "clients/new/params.pilot.bicepparam", "clients/gone/params.prod.bicepparam"],
            p => p == Params ? "param tier = 'standard'\n" : p.Contains("/new/", StringComparison.Ordinal) ? null : "old", new PlaybookTester(_root));

        Assert.Contains("- `deployLocks`: (not set) → `false`", text, StringComparison.Ordinal);
        Assert.Contains("- `tier`: `'standard'` → `'none'`", text, StringComparison.Ordinal);
        Assert.Contains("**acme**: `params.prod.bicepparam` changed. It decides the network, locks, policies and roles", text, StringComparison.Ordinal);
        Assert.Contains("- `clients/acme/notes.md`", text, StringComparison.Ordinal);
        Assert.Contains("- `clients/old/soar.config.json` (removed)", text, StringComparison.Ordinal);
        Assert.Contains("### New infrastructure parameters: new, `params.pilot.bicepparam`", text, StringComparison.Ordinal);
        Assert.Contains("Removed.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("No playbooks or client settings.", text, StringComparison.Ordinal);
    }

    /// <summary>Taking a line out isn't switching it off: the kit then uses its default, and for these that's on.</summary>
    [Theory]
    [InlineData("""{ "quickWins": { "phishing": false } }""", """{ "quickWins": {} }""", "quick win `phishing` is switched on", "`phishing`: `false` → (not set, so `true`)")]
    [InlineData("""{ "quickWins": { "phishing": false } }""", """{ }""", "quick win `phishing` is switched on", "`phishing`: `false` → (not set, so `true`)")]
    [InlineData("""{ "quickWins": { "phishing": false } }""", """{ "quickWins": { "phishing": true } }""", "quick win `phishing` is switched on", "`phishing`: `false` → `true`")]
    [InlineData("""{ "phishing": { "closeClean": true } }""", """{ "phishing": {} }""", null, "`closeClean`: `true` → (not set, so `false`)")]
    [InlineData("""{ "phishing": {} }""", """{ "phishing": { "closeClean": true } }""", "`phishing` changed. It's one of the kit's safety settings", "`closeClean`: (not set) → `true`")]
    [InlineData("""{ "actions": { "IsolateDevice": { "enabled": false } } }""", """{ "actions": {} }""", "`actions` changed", "`IsolateDevice.enabled`: `false` → (not set, so `true`)")]
    [InlineData("""{ "approvals": { "defaultTimeout": "00:20:00" } }""", """{ "approvals": {} }""", "`approvals` changed", "`defaultTimeout`: `00:20:00` → (not set, so `04:00:00`)")]
    [InlineData("""{ "pilot": { "userGroupId": "g" } }""", """{ }""", "The pilot limits are gone", "`userGroupId`: `g` → (not set)")]
    [InlineData("""{ "deployment": { "location": "x" } }""", """{ "deployment": {} }""", null, "`location`: `x` → (not set)")]
    public void A_setting_that_is_taken_out_says_what_applies_now(string before, string after, string? warning, string line)
    {
        static string Config(string s) => s.TrimEnd()[..^1].TrimEnd() + (s.Contains(':', StringComparison.Ordinal) ? ", " : "") + "\"client\": \"acme\", \"mode\": \"Enforce\" }";
        var repo = SetupRepo(new() { ["clients/acme/soar.config.json"] = Config(after) });
        var text = Reviewer.Review(repo, ["clients/acme/soar.config.json"], _ => Config(before), new PlaybookTester(_root));

        Assert.Contains(line, text, StringComparison.Ordinal);
        if (warning is not null)
        {
            Assert.Contains(warning, text[..text.IndexOf("### Client", StringComparison.Ordinal)], StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Only_a_client_whose_files_are_all_gone_is_reported_as_left_running()
    {
        var repo = SetupRepo(new()
        {
            ["clients/byhand/soar.config.json"] = """{ "mode": "DryRun" }""",
            ["clients/newname/soar.config.json"] = """{ "mode": "DryRun" }""",
        });
        string[] changed = ["clients/byhand/release.json", "clients/oldname/soar.config.json", "clients/oldname/params.prod.bicepparam", "clients/newname/soar.config.json", "clients/_template/release.json"];

        var text = Reviewer.Review(repo, changed, _ => null, new PlaybookTester(_root));
        Assert.Equal(1, text.Split("keeps running in that tenant").Length - 1);
        Assert.Contains("**oldname** isn't managed from here", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_handles_removed_broken_non_object_and_unchanged_release_files()
    {
        var repo = SetupRepo(new()
        {
            ["clients/broken/release.json"] = "{ not json",
            ["clients/array/release.json"] = "[]",
            ["clients/weird/release.json"] = """{ "updates": { "merge": 123, "allow": true }, "environments": { "prod": "bad-env", "pilot": { "version": 42 } } }""",
            ["clients/same/release.json"] = """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.0.0" } } }""",
            ["clients/newrel/release.json"] = """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.0.0" } } }""",
        });

        var changed = new[]
        {
            "clients/gone/release.json",
            "clients/broken/release.json",
            "clients/array/release.json",
            "clients/weird/release.json",
            "clients/same/release.json",
            "clients/newrel/release.json",
        };
        var before = new Dictionary<string, string?>
        {
            ["clients/broken/release.json"] = "{ invalid before",
            ["clients/weird/release.json"] = """{ "updates": { "merge": "review" }, "environments": { "prod": { "version": "v1.0.0" } } }""",
            ["clients/same/release.json"] = """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.0.0" } } }""",
        };

        var text = Reviewer.Review(repo, changed, p => before.GetValueOrDefault(p), new PlaybookTester(_root));
        Assert.Contains("### Removed release file: gone", text, StringComparison.Ordinal);
        // Deleting the files deletes nothing in Azure.
        Assert.Contains("⚠️ **gone** isn't managed from here any more, but the kit keeps running in that tenant", text, StringComparison.Ordinal);
        Assert.Contains("The release file isn't valid JSON.", text, StringComparison.Ordinal);
        Assert.Contains("empty or isn't a JSON object", text, StringComparison.Ordinal);
        Assert.Contains("### Release: weird", text, StringComparison.Ordinal);
        Assert.Contains("No release or update policy changes.", text, StringComparison.Ordinal);
        Assert.Contains("### New release: newrel", text, StringComparison.Ordinal);
        Assert.Contains("Environment `prod`: (unset) → **v1.0.0**", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_handles_new_client_capped_playbook_mode_and_non_object_previous_client()
    {
        var repo = SetupRepo(new()
        {
            ["playbooks/a-a.json"] = Playbook("a-a", tests: """, "tests": [ { "name": "t", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "expect": { "automatic": ["revoke-sessions"] } } ]"""),
            ["clients/acme/soar.config.json"] = Client("\"a-a\": \"Enforce\", \"missing\": \"DryRun\"", mode: "DryRun"),
        });

        var newClientText = Reviewer.Review(repo, ["clients/acme/soar.config.json"], _ => null, new PlaybookTester(_root));
        Assert.Contains("### New client: acme", newClientText, StringComparison.Ordinal);
        Assert.Contains("runs as DryRun, because the client is in DryRun", newClientText, StringComparison.Ordinal);
        Assert.Contains("❌ error:", newClientText, StringComparison.Ordinal);

        // Non-object previous JSON shouldn't crash ChangedSettings.
        var weirdBeforeText = Reviewer.Review(repo, ["clients/acme/soar.config.json"], _ => "[]", new PlaybookTester(_root));
        Assert.Contains("### Client: acme", weirdBeforeText, StringComparison.Ordinal);

        // Invalid previous JSON and unchanged client config both report cleanly.
        var badBefore = Reviewer.Review(repo, ["clients/acme/soar.config.json"], _ => "{ bad", new PlaybookTester(_root));
        Assert.Contains("### Client: acme", badBefore, StringComparison.Ordinal);

        var sameClient = Client("\"a-a\": \"DryRun\"", mode: "DryRun");
        var sameRepo = SetupRepo(new() { ["playbooks/a-a.json"] = Playbook("a-a"), ["clients/acme/soar.config.json"] = sameClient });
        var unchanged = Reviewer.Review(sameRepo, ["clients/acme/soar.config.json"], _ => sameClient, new PlaybookTester(_root));
        Assert.Contains("No change in what runs.", unchanged, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_handles_symlinked_release_file_and_minor_or_unprefixed_versions()
    {
        var outside = Path.Combine(_root, "outside-release.json");
        File.WriteAllText(outside, """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.0.0" } } }""");
        var repo = SetupRepo(new()
        {
            ["clients/minor/release.json"] = """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.2.0" }, "pilot": { "version": "2.0.0" } } }""",
        });
        Directory.CreateDirectory(Path.Combine(_root, "clients", "linked"));
        File.CreateSymbolicLink(Path.Combine(_root, "clients", "linked", "release.json"), outside);

        var text = Reviewer.Review(
            repo,
            ["clients/linked/release.json", "clients/minor/release.json"],
            p => p.Contains("minor", StringComparison.Ordinal)
                ? """{ "updates": { "automatic": true }, "environments": { "prod": { "version": "v1.1.0" }, "pilot": { "version": "1.0.0" } } }"""
                : null,
            new PlaybookTester(_root));
        Assert.Contains("couldn't be read: Symlinks aren't allowed", text, StringComparison.Ordinal);
        Assert.Contains("Environment `prod`: v1.1.0 → **v1.2.0**", text, StringComparison.Ordinal);
        Assert.DoesNotContain("jumps a major version", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Git_helpers_read_merge_base_changed_files_and_file_at_commit()
    {
        RunGit("init", "-b", "main");
        RunGit("config", "user.name", "Test");
        RunGit("config", "user.email", "test@example.com");

        Directory.CreateDirectory(Path.Combine(_root, "playbooks"));
        File.WriteAllText(Path.Combine(_root, "playbooks", "a-a.json"), Playbook("a-a"));
        RunGit("add", ".");
        RunGit("commit", "-m", "base");
        var baseSha = RunGit("rev-parse", "HEAD").Trim();

        File.WriteAllText(Path.Combine(_root, "playbooks", "a-a.json"), Playbook("a-a", steps: """{ "do": "revoke-sessions", "because": "updated" }"""));
        File.WriteAllText(Path.Combine(_root, "playbooks", "b-b.json"), Playbook("b-b"));
        RunGit("add", ".");
        RunGit("commit", "-m", "change");

        Assert.Equal(baseSha, Reviewer.MergeBase(_root, baseSha));
        var changed = Reviewer.ChangedFiles(_root, baseSha);
        Assert.Equal(["playbooks/a-a.json", "playbooks/b-b.json"], changed);
        Assert.Contains("\"a-a\"", Reviewer.FileAt(_root, baseSha, "playbooks/a-a.json"), StringComparison.Ordinal);
        Assert.Null(Reviewer.FileAt(_root, baseSha, "playbooks/b-b.json"));
        Assert.Throws<CliException>(() => Reviewer.MergeBase(_root, "nonexistent-ref-xyz"));
    }

    [Fact]
    public void Review_surfaces_playbook_authoring_warnings_under_check_these_before_approving()
    {
        const string Steps = """
            { "do": "revoke-sessions" },
            { "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } },
            { "do": "notify-teams", "with": { "message": "{{user.name}} has been signed out." } }
            """;
        var repo = SetupRepo(new()
        {
            ["playbooks/noisy.json"] = Playbook("noisy", """{ "alertNameContains": ["travel", "impossible travel"] }""", Steps),
        });

        var text = Reviewer.Review(repo, ["playbooks/noisy.json"], _ => null, new PlaybookTester(_root));

        Assert.Contains("### Check these before approving", text, StringComparison.Ordinal);
        Assert.Contains("**noisy**: trigger: alertNameContains \"impossible travel\" is already covered by \"travel\".", text, StringComparison.Ordinal);
        Assert.Contains("**noisy**: trigger: Steps act on accounts, but \"mustHave\" doesn't require \"account\".", text, StringComparison.Ordinal);
        Assert.Contains("**noisy**: step 2 (revoke-sessions): This will never run because step 1 already runs revoke-sessions", text, StringComparison.Ordinal);
        Assert.Contains("**noisy**: step 3 (notify-teams), message: A Teams card is sent even in DryRun", text, StringComparison.Ordinal);
    }

    private string RunGit(params string[] args)
    {
        var psi = new ProcessStartInfo("git") { WorkingDirectory = _root, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var err = p.StandardError.ReadToEndAsync();
        var stdout = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"git {string.Join(' ', args)} failed: {err.GetAwaiter().GetResult()}");
        return stdout;
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
