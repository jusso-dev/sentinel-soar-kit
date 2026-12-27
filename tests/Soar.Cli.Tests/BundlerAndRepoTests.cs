using Soar.Core.Model;

namespace Soar.Cli.Tests;

public sealed class BundlerAndRepoTests : IDisposable
{
    private const string Tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
    private readonly string _root = Directory.CreateTempSubdirectory("soar-repo-").FullName;

    private static string Playbook(string id, string body = """{ "do": "revoke-sessions" }""", string tests = """, "tests": [ { "name": "t", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "expect": { "automatic": ["revoke-sessions"] } } ]""") =>
        $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{id}}", "description": "D", "owner": "O", "trigger": { "alertNameContains": ["travel"] }, "steps": [ {{body}} ]{{tests}} }""";

    private static string Client(string playbooks, string tenant = Tenant, string mode = "Enforce") =>
        $$"""{ "client": "acme", "tenantId": "{{tenant}}", "mode": "{{mode}}", "playbooks": { {{playbooks}} } }""";

    private void Write(string relativePath, string content)
    {
        var full = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Load_rejects_empty_root(string root) =>
        Assert.Throws<CliException>(() => PlaybookRepo.Load(root));

    [Fact]
    public void Load_rejects_missing_playbooks_folder() =>
        Assert.Contains("No playbooks folder", Assert.Throws<CliException>(() => PlaybookRepo.Load(_root)).Message, StringComparison.Ordinal);

    [Fact]
    public void Load_rejects_symlinked_playbook_and_oversized_files()
    {
        Write("playbooks/good.json", Playbook("good"));
        var outside = Path.Combine(_root, "outside.json");
        File.WriteAllText(outside, Playbook("linked"));
        File.CreateSymbolicLink(Path.Combine(_root, "playbooks", "linked.json"), outside);
        Write("playbooks/huge.json", new string(' ', (int)PlaybookRepo.MaxFileBytes + 10));

        var repo = PlaybookRepo.Load(_root);
        var linked = repo.Library.Single(p => p.Id == "linked");
        Assert.Null(linked.Playbook);
        Assert.Contains("Symlinks aren't allowed", Assert.Single(linked.Issues).Message, StringComparison.Ordinal);

        var huge = repo.Library.Single(p => p.Id == "huge");
        Assert.Null(huge.Playbook);
        Assert.Contains("exceeds the", Assert.Single(huge.Issues).Message, StringComparison.Ordinal);

        Assert.NotNull(repo.Library.Single(p => p.Id == "good").Playbook);
    }

    [Fact]
    public void Load_rejects_symlinked_playbooks_folder_and_symlinked_client_config()
    {
        var realDir = Path.Combine(_root, "real-playbooks");
        Directory.CreateDirectory(realDir);
        File.WriteAllText(Path.Combine(realDir, "a-a.json"), Playbook("a-a"));
        Directory.CreateSymbolicLink(Path.Combine(_root, "playbooks"), realDir);
        Assert.Contains("symlinked folder", Assert.Throws<CliException>(() => PlaybookRepo.Load(_root)).Message, StringComparison.Ordinal);

        Directory.Delete(Path.Combine(_root, "playbooks"));
        Write("playbooks/a-a.json", Playbook("a-a"));
        var outsideConfig = Path.Combine(_root, "outside-config.json");
        File.WriteAllText(outsideConfig, Client("\"a-a\": \"DryRun\""));
        Directory.CreateDirectory(Path.Combine(_root, "clients", "acme"));
        File.CreateSymbolicLink(Path.Combine(_root, "clients", "acme", "soar.config.json"), outsideConfig);

        var repo = PlaybookRepo.Load(_root);
        var acme = Assert.Single(repo.Clients);
        Assert.Contains("Symlinks aren't allowed", Assert.Single(acme.Issues).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("\"not-an-object\"")]
    [InlineData("123")]
    [InlineData("null")]
    public void ParseClient_rejects_non_object_json_root(string json)
    {
        var client = PlaybookRepo.ParseClient("clients/acme/soar.config.json", "acme", json, [], []);
        var issue = Assert.Single(client.Issues);
        Assert.False(issue.IsWarning);
        Assert.Contains("must be a JSON object", issue.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ParseClient_reports_malformed_json_and_unused_own_playbook_warning()
    {
        var broken = PlaybookRepo.ParseClient("clients/acme/soar.config.json", "acme", "{ bad", [], []);
        Assert.Contains("valid JSON", Assert.Single(broken.Issues).Message, StringComparison.Ordinal);

        var own = PlaybookRepo.ReadPlaybook("clients/acme/playbooks/custom.json", Playbook("custom"));
        var client = PlaybookRepo.ParseClient("clients/acme/soar.config.json", "acme", Client(""), [own], []);
        var warn = Assert.Single(client.Issues);
        Assert.True(warn.IsWarning);
        Assert.Contains("isn't listed", warn.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void KqlErrors_reports_accurate_line_even_when_query_mentions_incident_variable_name()
    {
        // "accounts" also appears inside the let header generated by LookupQuery.Build.
        var json = Playbook("a-a").Replace("\"steps\"", "\"lookups\": [ { \"name\": \"x\", \"source\": \"sentinel\", \"query\": \"accounts\\n| wher x == 1\" } ], \"steps\"", StringComparison.Ordinal);
        var file = PlaybookRepo.ReadPlaybook("playbooks/a-a.json", json);
        var issue = Assert.Single(file.Issues, i => !i.IsWarning);
        Assert.Contains("line 2", issue.Message, StringComparison.Ordinal);
        Assert.Contains("wher", issue.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Bundler_validates_commit_tenant_and_playbook_errors()
    {
        Write("playbooks/a-a.json", Playbook("a-a"));
        Write("clients/acme/soar.config.json", Client("\"a-a\": \"DryRun\""));
        Write("clients/badtenant/soar.config.json", Client("\"a-a\": \"DryRun\"", tenant: "not-a-guid"));

        var repo = PlaybookRepo.Load(_root);
        Assert.Contains("commit SHA", Assert.Throws<CliException>(() => Bundler.Build(repo, "acme", "  ")).Message, StringComparison.Ordinal);
        Assert.Contains("would be refused", Assert.Throws<CliException>(() => Bundler.Build(repo, "badtenant", "abc123")).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Bundler_ignores_missing_playbook_already_reported_in_client_issues_and_fails_cleanly()
    {
        Write("playbooks/a-a.json", Playbook("a-a"));
        Write("clients/acme/soar.config.json", Client("\"missing\": \"DryRun\""));
        var repo = PlaybookRepo.Load(_root);
        var ex = Assert.Throws<CliException>(() => Bundler.Build(repo, "acme", "abc123"));
        Assert.Contains("There's no playbook called \"missing\"", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Repo_Find_searches_library_and_client_own_playbooks()
    {
        Write("playbooks/lib-one.json", Playbook("lib-one"));
        Write("clients/acme/soar.config.json", Client("\"own-one\": \"DryRun\""));
        Write("clients/acme/playbooks/own-one.json", Playbook("own-one"));
        var repo = PlaybookRepo.Load(_root);

        Assert.Equal("playbooks/lib-one.json", repo.Find("lib-one")?.Path);
        Assert.Equal("clients/acme/playbooks/own-one.json", repo.Find("own-one")?.Path);
        Assert.Null(repo.Find("nope"));
    }

    [Fact]
    public void ReadFolder_rejects_symlinked_client_playbooks_folder_and_TryReadTextSafe_handles_missing_file()
    {
        Write("playbooks/a-a.json", Playbook("a-a"));
        Write("clients/acme/soar.config.json", Client("\"a-a\": \"DryRun\""));
        var targetDir = Path.Combine(_root, "external-playbooks");
        Directory.CreateDirectory(targetDir);
        File.WriteAllText(Path.Combine(targetDir, "own.json"), Playbook("own"));
        Directory.CreateSymbolicLink(Path.Combine(_root, "clients", "acme", "playbooks"), targetDir);

        var repo = PlaybookRepo.Load(_root);
        var issue = Assert.Single(Assert.Single(repo.Clients[0].Own).Issues);
        Assert.Contains("Symlinks aren't allowed", issue.Message, StringComparison.Ordinal);

        Assert.False(PlaybookRepo.TryReadTextSafe(Path.Combine(_root, "missing.json"), out _, out var err));
        Assert.Equal("File not found.", err);
    }

    [Fact]
    public void KqlErrors_deduplicates_multiple_diagnostics_on_the_same_line()
    {
        var json = Playbook("a-a").Replace("\"steps\"", "\"lookups\": [ { \"name\": \"x\", \"source\": \"sentinel\", \"query\": \"SigninLogs | | where ===\" } ], \"steps\"", StringComparison.Ordinal);
        var file = PlaybookRepo.ReadPlaybook("playbooks/a-a.json", json);
        var issue = Assert.Single(file.Issues, i => !i.IsWarning);
        Assert.Contains("line 1", issue.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Bundler_rejects_bundle_exceeding_max_bytes()
    {
        var pad = new string('a', 7800);
        var entries = new List<string>();
        for (var i = 0; i < 270; i++)
        {
            var id = $"big-{i:D3}";
            var pb = $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{id}}", "description": "D", "owner": "O", "trigger": { "alertNameContains": ["travel"] }, "lookups": [ { "name": "q", "source": "sentinel", "query": "// {{pad}}\nSigninLogs | take 1" } ], "steps": [ { "do": "revoke-sessions" } ] }""";
            Write($"playbooks/{id}.json", pb);
            entries.Add($"\"{id}\": \"DryRun\"");
        }

        Write("clients/acme/soar.config.json", Client(string.Join(", ", entries), mode: "DryRun"));
        var repo = PlaybookRepo.Load(_root);
        var ex = Assert.Throws<CliException>(() => Bundler.Build(repo, "acme", "abc123"));
        Assert.Contains("exceeds the", ex.Message, StringComparison.Ordinal);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
