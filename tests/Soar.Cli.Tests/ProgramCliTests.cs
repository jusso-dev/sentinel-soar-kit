using System.Diagnostics;

namespace Soar.Cli.Tests;

public sealed class ProgramCliTests : IDisposable
{
    private const string Tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
    private readonly string _root = Directory.CreateTempSubdirectory("soar-prog-").FullName;

    private static string Playbook(string id, string steps = """{ "do": "revoke-sessions" }""", string tests = """, "tests": [ { "name": "t", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "expect": { "automatic": ["revoke-sessions"] } } ]""") =>
        $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{id}}", "description": "D", "owner": "O", "trigger": { "alertNameContains": ["travel"] }, "steps": [ {{steps}} ]{{tests}} }""";

    private static string Client(string playbooks, string mode = "Enforce") =>
        $$"""{ "client": "acme", "tenantId": "{{Tenant}}", "mode": "{{mode}}", "playbooks": { {{playbooks}} } }""";

    private void Write(string relativePath, string content)
    {
        var full = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    private static (int Code, string Out, string Err) Run(string[] args, Func<string, string?>? getEnv = null, string? cwd = null)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = Program.Run(args, stdout, stderr, getEnv ?? (_ => null), cwd);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("help")]
    public void Help_prints_usage_and_exits_zero(string arg)
    {
        var (code, stdout, stderr) = Run([arg]);
        Assert.Equal(0, code);
        Assert.Contains("usage: soar", stdout, StringComparison.Ordinal);
        Assert.Empty(stderr);
    }

    [Fact]
    public void Invalid_commands_and_options_return_exit_code_2()
    {
        Assert.Equal(2, Run([]).Code);
        Assert.Equal(2, Run(["unknown"]).Code);
        Assert.Equal(2, Run(["review", "extra"]).Code);
        Assert.Equal(2, Run(["check", "--base", "main"]).Code);
        Assert.Equal(2, Run(["check", "--bogus"]).Code);
        Assert.Equal(2, Run(["check", "--root"]).Code);
        Assert.Equal(2, Run(["check", "--root", ""]).Code);
        Assert.Equal(2, Run(["check", "playbooks/a.json", "--root", ""]).Code);
        Assert.Equal(2, Run(["explain"]).Code);
        Assert.Equal(2, Run(["try"]).Code);
        Assert.Equal(2, Run(["new"]).Code);
        Assert.Equal(2, Run(["review", "--root", _root]).Code);
        Assert.Equal(2, Run(["bundle", "--root", _root]).Code);
        Assert.Equal(2, Run(["check"], cwd: _root).Code);
    }

    [Fact]
    public void Check_command_reports_ok_and_fail_with_github_actions_annotations()
    {
        Write("playbooks/good.json", Playbook("good"));
        Write("clients/acme/soar.config.json", Client("\"good\": \"Enforce\""));

        var ok = Run(["check", "--root", _root]);
        Assert.Equal(0, ok.Code);
        Assert.Contains("ok    playbooks/good.json  (1/1 tests)", ok.Out, StringComparison.Ordinal);
        Assert.Contains("All good.", ok.Out, StringComparison.Ordinal);

        // Add broken playbook, failing test playbook, and client with warning + error.
        Write("playbooks/broken.json", Playbook("broken", steps: """{ "do": "nope" }"""));
        Write("playbooks/failing-test.json", Playbook("failing-test", tests: """, "tests": [ { "name": "fail", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "expect": { "automatic": [] } } ]"""));
        Write("playbooks/no-tests.json", Playbook("no-tests", tests: ""));

        var fail = Run(["check", "--root", _root], getEnv: k => k == "GITHUB_ACTIONS" ? "true" : null);
        Assert.Equal(1, fail.Code);
        Assert.Contains("FAIL  playbooks/broken.json", fail.Out, StringComparison.Ordinal);
        Assert.Contains("FAIL  playbooks/failing-test.json", fail.Out, StringComparison.Ordinal);
        Assert.Contains("::error file=playbooks/broken.json::", fail.Out, StringComparison.Ordinal);
        Assert.Contains("::error file=playbooks/failing-test.json::Test \"fail\":", fail.Out, StringComparison.Ordinal);
        Assert.Contains("::warning file=playbooks/no-tests.json::", fail.Out, StringComparison.Ordinal);
        Assert.Contains("Fix the lines marked FAIL.", fail.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void Check_supports_single_file_and_json_output_modes()
    {
        Write("playbooks/good.json", Playbook("good"));
        Write("playbooks/bad.json", Playbook("bad", steps: """{ "do": "nope" }"""));
        Write("playbooks/warn-only.json", Playbook("warn-only", tests: ""));
        Write("clients/acme/soar.config.json", Client("\"good\": \"Enforce\", \"missing\": \"DryRun\""));

        // Full repo JSON output.
        var repoJson = Run(["check", "--json", "--root", _root]);
        Assert.Equal(1, repoJson.Code);
        var rootDoc = System.Text.Json.Nodes.JsonNode.Parse(repoJson.Out)!.AsObject();
        Assert.False((bool)rootDoc["ok"]!);
        Assert.Equal(3, rootDoc["playbooks"]!.AsArray().Count);
        Assert.Single(rootDoc["clients"]!.AsArray());
        Assert.Equal("Enforce", (string?)rootDoc["clients"]![0]!["playbooks"]!["good"]);
        Assert.Equal("warning", (string?)rootDoc["playbooks"]!.AsArray().Single(n => (string?)n!["id"] == "warn-only")!["issues"]![0]!["severity"]);

        // Single-file check by repo-relative path + --json.
        var singleOk = Run(["check", "playbooks/good.json", "--json", "--root", _root]);
        Assert.Equal(0, singleOk.Code);
        var singleDoc = System.Text.Json.Nodes.JsonNode.Parse(singleOk.Out)!.AsObject();
        Assert.True((bool)singleDoc["ok"]!);
        Assert.Equal("playbooks/good.json", (string?)singleDoc["playbooks"]![0]!["path"]);
        Assert.Empty(singleDoc["clients"]!.AsArray());

        // Single-file check by absolute path outside any repo (no --root).
        var standalone = Path.Combine(_root, "standalone.json");
        File.WriteAllText(standalone, Playbook("standalone"));
        var outside = Run(["check", standalone], cwd: _root);
        Assert.Equal(0, outside.Code);
        Assert.Contains("ok  ", outside.Out, StringComparison.Ordinal);

        // Single-file check failing, symlinked, missing, folder, and invalid path.
        var singleBad = Run(["check", "playbooks/bad.json", "--root", _root]);
        Assert.Equal(1, singleBad.Code);
        Assert.Contains("FAIL  playbooks/bad.json", singleBad.Out, StringComparison.Ordinal);

        var linked = Path.Combine(_root, "playbooks", "linked.json");
        File.CreateSymbolicLink(linked, standalone);
        var symRes = Run(["check", "playbooks/linked.json", "--root", _root]);
        Assert.Equal(1, symRes.Code);
        Assert.Contains("Symlinks aren't allowed", symRes.Out, StringComparison.Ordinal);

        Assert.Equal(2, Run(["check", "playbooks/does-not-exist.json", "--root", _root]).Code);
        Assert.Equal(2, Run(["check", "playbooks", "--root", _root]).Code);
        Assert.Equal(2, Run(["check", "bad\0file.json", "--root", _root]).Code);
        Assert.Equal(2, Run(["check", "   ", "--root", _root]).Code);
    }

    [Fact]
    public void Annotate_escapes_special_characters_for_github_actions()
    {
        using var sw = new StringWriter();
        Program.Annotate("a:b,c%d\re\nf", "msg % \r \n", warning: true, sw, k => k == "GITHUB_ACTIONS" ? "true" : null);
        Assert.Equal("::warning file=a%3Ab%2Cc%25d%0De%0Af::msg %25 %0D %0A" + Environment.NewLine, sw.ToString());
    }

    [Fact]
    public void Explain_command_handles_valid_typo_and_broken_playbooks()
    {
        Write("playbooks/impossible-travel.json", Playbook("impossible-travel"));
        Write("playbooks/broken.json", Playbook("broken", steps: """{ "do": "nope" }"""));

        var ok = Run(["explain", "impossible-travel", "--root", _root]);
        Assert.Equal(0, ok.Code);
        Assert.Contains("**impossible-travel**", ok.Out, StringComparison.Ordinal);

        var typo = Run(["explain", "impossible-travl", "--root", _root]);
        Assert.Equal(2, typo.Code);
        Assert.Contains("Did you mean \"impossible-travel\"?", typo.Err, StringComparison.Ordinal);

        var broken = Run(["explain", "broken", "--root", _root]);
        Assert.Equal(2, broken.Code);
        Assert.Contains("has mistakes", broken.Err, StringComparison.Ordinal);
    }

    [Fact]
    public void Try_command_runs_against_all_samples_and_single_sample()
    {
        var repoRoot = RepoRoot();
        var all = Run(["try", "admin-at-risk", "--root", repoRoot]);
        Assert.Equal(0, all.Code);
        Assert.Contains("identity-high: runs", all.Out, StringComparison.Ordinal);
        Assert.Contains("Nothing was looked up", all.Out, StringComparison.Ordinal);

        var single = Run(["try", "ransomware", "--sample", "identity-high", "--root", repoRoot]);
        Assert.Equal(0, single.Code);
        Assert.Contains("identity-high: doesn't run", single.Out, StringComparison.Ordinal);

        var withSteps = Run(["try", "out-of-hours-high", "--sample", "identity-high", "--root", repoRoot]);
        Assert.Equal(0, withSteps.Code);
        Assert.Contains("identity-high: runs", withSteps.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void New_command_creates_playbook_and_guards_errors()
    {
        Directory.CreateDirectory(Path.Combine(_root, "playbooks"));
        var noSource = Run(["new", "first-one", "--root", _root]);
        Assert.Equal(2, noSource.Code);
        Assert.Contains("no playbook to copy", noSource.Err, StringComparison.Ordinal);

        Write("playbooks/template-one.json", Playbook("template-one"));
        Write("playbooks/broken-one.json", Playbook("broken-one", steps: """{ "do": "nope" }"""));

        var created = Run(["new", "my-copy", "--root", _root]);
        Assert.Equal(0, created.Code);
        Assert.Contains("Created playbooks/my-copy.json from template-one", created.Out, StringComparison.Ordinal);
        Assert.Contains("\"id\": \"my-copy\"", File.ReadAllText(Path.Combine(_root, "playbooks", "my-copy.json")), StringComparison.Ordinal);

        var fromExplicit = Run(["new", "second-copy", "--from", "my-copy", "--root", _root]);
        Assert.Equal(0, fromExplicit.Code);
        Assert.Contains("from my-copy", fromExplicit.Out, StringComparison.Ordinal);

        Assert.Contains("already exists", Run(["new", "my-copy", "--root", _root]).Err, StringComparison.Ordinal);
        Assert.Contains("isn't a valid playbook ID", Run(["new", "respond-bad", "--root", _root]).Err, StringComparison.Ordinal);
        Assert.Contains("no playbook called \"missing\"", Run(["new", "third-copy", "--from", "missing", "--root", _root]).Err, StringComparison.Ordinal);
        Assert.Contains("has mistakes", Run(["new", "fourth-copy", "--from", "broken-one", "--root", _root]).Err, StringComparison.Ordinal);
    }

    [Fact]
    public void Bundle_command_writes_bundle_creating_parent_dir_and_rejects_bad_paths()
    {
        Write("playbooks/a-a.json", Playbook("a-a"));
        Write("clients/acme/soar.config.json", Client("\"a-a\": \"Enforce\""));

        var outFile = Path.Combine(_root, "nested", "out", "bundle.json");
        var ok = Run(["bundle", "--root", _root, "--client", "acme", "--commit", "deadbeef", "--out", outFile]);
        Assert.Equal(0, ok.Code);
        Assert.True(File.Exists(outFile));
        Assert.Contains("Wrote ", ok.Out, StringComparison.Ordinal);

        var dirTarget = Path.Combine(_root, "nested");
        var dirFail = Run(["bundle", "--root", _root, "--client", "acme", "--commit", "deadbeef", "--out", dirTarget]);
        Assert.Equal(2, dirFail.Code);
        Assert.Contains("is a directory", dirFail.Err, StringComparison.Ordinal);

        var symlinkTarget = Path.Combine(_root, "link-out.json");
        File.CreateSymbolicLink(symlinkTarget, outFile);
        var symFail = Run(["bundle", "--root", _root, "--client", "acme", "--commit", "deadbeef", "--out", symlinkTarget]);
        Assert.Equal(2, symFail.Code);
        Assert.Contains("symlink", symFail.Err, StringComparison.Ordinal);
    }

    [Fact]
    public void Catalog_command_writes_checks_and_rejects_missing_root_or_symlink()
    {
        var missing = Run(["catalog", "--root", Path.Combine(_root, "missing")]);
        Assert.Equal(2, missing.Code);
        Assert.Contains("not found", missing.Err, StringComparison.Ordinal);

        var staleCheck = Run(["catalog", "--check", "--root", _root]);
        Assert.Equal(1, staleCheck.Code);
        Assert.Contains("FAIL  playbooks/catalog.json is out of date", staleCheck.Out, StringComparison.Ordinal);

        var write = Run(["catalog", "--root", _root]);
        Assert.Equal(0, write.Code);
        Assert.Contains("Wrote playbooks/catalog.json", write.Out, StringComparison.Ordinal);
        Assert.Contains("Wrote schemas/playbook.schema.json", write.Out, StringComparison.Ordinal);
        Assert.Contains("Wrote studio/catalog.js", write.Out, StringComparison.Ordinal);

        var freshCheck = Run(["catalog", "--check", "--root", _root]);
        Assert.Equal(0, freshCheck.Code);
        Assert.Contains("The generated files are current.", freshCheck.Out, StringComparison.Ordinal);

        // Symlinked generated file must be refused.
        var catalogPath = Path.Combine(_root, "playbooks", "catalog.json");
        var target = Path.Combine(_root, "other.json");
        File.WriteAllText(target, "{}");
        File.Delete(catalogPath);
        File.CreateSymbolicLink(catalogPath, target);
        var symCheck = Run(["catalog", "--check", "--root", _root]);
        Assert.Equal(2, symCheck.Code);
        Assert.Contains("symlinked generated file", symCheck.Err, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_command_runs_against_git_repo_and_FindRoot_locates_solution()
    {
        RunGit("init", "-b", "main");
        RunGit("config", "user.name", "Test");
        RunGit("config", "user.email", "test@example.com");
        Write("SentinelSoarKit.slnx", "<Solution />");
        Write("playbooks/a-a.json", Playbook("a-a"));
        RunGit("add", ".");
        RunGit("commit", "-m", "base");
        var baseSha = RunGit("rev-parse", "HEAD").Trim();

        Write("playbooks/b-b.json", Playbook("b-b"));
        RunGit("add", ".");
        RunGit("commit", "-m", "add b-b");

        Assert.Equal(Path.GetFullPath(_root), Program.FindRoot(Path.Combine(_root, "playbooks")));

        var review = Run(["review", "--base", baseSha], cwd: Path.Combine(_root, "playbooks"));
        Assert.Equal(0, review.Code);
        Assert.Contains("### New playbook: b-b", review.Out, StringComparison.Ordinal);

        var badRef = Run(["review", "--base", "--output=/tmp/bad", "--root", _root]);
        Assert.Equal(2, badRef.Code);
        Assert.Contains("Invalid git base ref", badRef.Err, StringComparison.Ordinal);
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

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
