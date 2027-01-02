using System.Text.Json.Nodes;

namespace Soar.Cli.Tests;

/// <summary>Everyday SOC CLI commands: soar list, soar match, and enhanced soar try (--file, --given, --json).</summary>
public sealed class SimulatorTests : IDisposable
{
    private const string Tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
    private readonly string _root = Directory.CreateTempSubdirectory("soar-sim-").FullName;

    private static string Playbook(
        string id,
        string name = "Test playbook",
        string trigger = """{ "alertNameContains": ["travel"], "mustHave": ["account"] }""",
        string steps = """{ "do": "revoke-sessions" }""",
        string extra = "") =>
        $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{name}}", "description": "D", "owner": "SOC team", "trigger": {{trigger}}, "steps": [ {{steps}} ]{{extra}} }""";

    private static string Client(string playbooks, string mode = "Enforce") =>
        $$"""{ "client": "acme", "tenantId": "{{Tenant}}", "mode": "{{mode}}", "playbooks": { {{playbooks}} } }""";

    private void Write(string relativePath, string content)
    {
        var full = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    private static (int Code, string Out, string Err) Run(string[] args, string? cwd = null)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = Program.Run(args, stdout, stderr, _ => null, cwd);
        return (code, stdout.ToString(), stderr.ToString());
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

    [Fact]
    public void List_shows_library_playbooks_in_text_and_json_including_invalid_files()
    {
        Write("playbooks/alpha.json", Playbook("alpha", "Alpha triage", steps: """{ "do": "revoke-sessions" }, { "do": "force-password-change" }"""));
        Write("playbooks/broken.json", Playbook("broken", "Broken", steps: """{ "do": "nope" }"""));

        var text = Run(["list", "--root", _root]);
        Assert.Equal(0, text.Code);
        Assert.Contains("alpha", text.Out, StringComparison.Ordinal);
        Assert.Contains("Alpha triage", text.Out, StringComparison.Ordinal);
        Assert.Contains("auto: revoke-sessions  |  asks: force-password-change", text.Out, StringComparison.Ordinal);
        Assert.Contains("broken", text.Out, StringComparison.Ordinal);
        Assert.Contains("INVALID", text.Out, StringComparison.Ordinal);
        Assert.Contains("2 playbooks.", text.Out, StringComparison.Ordinal);

        var jsonRes = Run(["list", "--json", "--root", _root]);
        Assert.Equal(0, jsonRes.Code);
        var doc = JsonNode.Parse(jsonRes.Out)!.AsObject();
        var playbooks = doc["playbooks"]!.AsArray();
        Assert.Equal(2, playbooks.Count);
        Assert.Equal("alpha", (string?)playbooks[0]!["id"]);
        Assert.True((bool)playbooks[0]!["valid"]!);
        Assert.Equal("revoke-sessions", (string?)playbooks[0]!["automatic"]![0]);
        Assert.Equal("force-password-change", (string?)playbooks[0]!["approval"]![0]);
        Assert.False((bool)playbooks[1]!["valid"]!);
    }

    [Fact]
    public void List_for_client_shows_effective_modes_caps_overrides_and_typo_suggestions()
    {
        Write("playbooks/alpha.json", Playbook("alpha", "Alpha triage"));
        Write("playbooks/beta.json", Playbook("beta", "Beta triage"));
        Write("clients/acme/playbooks/alpha.json", Playbook("alpha", "Acme custom alpha"));
        Write("clients/acme/soar.config.json", Client("\"alpha\": \"Enforce\", \"beta\": \"Off\"", mode: "DryRun"));

        var text = Run(["list", "--client", "acme", "--root", _root]);
        Assert.Equal(0, text.Code);
        Assert.Contains("Client acme (overall mode: DryRun)", text.Out, StringComparison.Ordinal);
        Assert.Contains("Enabled (1):", text.Out, StringComparison.Ordinal);
        Assert.Contains("[DryRun] (configured Enforce, capped by client DryRun) (client override)  Acme custom alpha", text.Out, StringComparison.Ordinal);
        Assert.Contains("Off (1):", text.Out, StringComparison.Ordinal);
        Assert.Contains("beta", text.Out, StringComparison.Ordinal);

        var jsonRes = Run(["list", "--client", "acme", "--json", "--root", _root]);
        Assert.Equal(0, jsonRes.Code);
        var doc = JsonNode.Parse(jsonRes.Out)!.AsObject();
        Assert.Equal("acme", (string?)doc["client"]);
        Assert.Equal("DryRun", (string?)doc["clientMode"]);
        var alpha = doc["playbooks"]!.AsArray().Single(p => (string?)p!["id"] == "alpha")!;
        Assert.True((bool)alpha["override"]!);
        Assert.Equal("Enforce", (string?)alpha["configuredMode"]);
        Assert.Equal("DryRun", (string?)alpha["effectiveMode"]);

        var typo = Run(["list", "--client", "acne", "--root", _root]);
        Assert.Equal(2, typo.Code);
        Assert.Contains("Did you mean \"acme\"?", typo.Err, StringComparison.Ordinal);
    }

    [Fact]
    public void Match_works_with_adhoc_alert_flags_entities_tactics_products_tags_and_given_facts()
    {
        var repoRoot = RepoRoot();
        var res = Run([
            "match",
            "--root", repoRoot,
            "--alert", "User restricted from sending email",
            "--severity", "High",
            "--product", "Microsoft Entra ID Protection",
            "--tactic", "InitialAccess",
            "--has", "account,device,ip,domain,url,file,email,app",
            "--tag", "vip",
            "--given", "user.isAdmin=true",
            "--given", "time.businessHours=false",
            "--given", "user.jobTitle=Chief Financial Officer",
        ]);
        Assert.Equal(0, res.Code);
        Assert.Contains("MATCH  compromised-sender", res.Out, StringComparison.Ordinal);
        Assert.Contains("MATCH  admin-at-risk", res.Out, StringComparison.Ordinal);
        Assert.Contains("MATCH  executive-watch", res.Out, StringComparison.Ordinal);
        Assert.Contains("MATCH  out-of-hours-high", res.Out, StringComparison.Ordinal);
        Assert.Contains("does     revoke-sessions on alice@contoso.com", res.Out, StringComparison.Ordinal);
        Assert.Contains("asks to  force-password-change on alice@contoso.com", res.Out, StringComparison.Ordinal);

        var none = Run(["match", "--root", repoRoot, "--alert", "Totally benign heartbeat", "--severity", "Informational", "--tag", "keep"]);
        Assert.Equal(0, none.Code);
        Assert.Contains("No playbooks matched this incident.", none.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void Match_with_client_respects_effective_modes_and_all_preview_flag()
    {
        Write("playbooks/one.json", Playbook("one", "One", steps: """{ "do": "revoke-sessions" }, { "do": "notify-teams", "with": { "message": "Alert" } }"""));
        Write("playbooks/two.json", Playbook("two", "Two", steps: """{ "do": "revoke-sessions" }"""));
        Write("playbooks/three.json", Playbook("three", "Three", steps: """{ "do": "revoke-sessions" }"""));
        Write("clients/acme/soar.config.json", Client("\"one\": \"ApprovalOnly\", \"two\": \"DryRun\"", mode: "Enforce"));

        var activeOnly = Run(["match", "--root", _root, "--alert", "Odd travel", "--has", "account", "--client", "acme"]);
        Assert.Equal(0, activeOnly.Code);
        Assert.Contains("MATCH  one  (One) [ApprovalOnly]", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("asks to  revoke-sessions on alice@contoso.com", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("does     notify-teams", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("MATCH  two  (Two) [DryRun]", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("dry-run  revoke-sessions on alice@contoso.com", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("2 enabled playbooks matched for acme.", activeOnly.Out, StringComparison.Ordinal);
        Assert.Contains("1 more would match if turned on for acme: three (pass --all to preview).", activeOnly.Out, StringComparison.Ordinal);

        var withAll = Run(["match", "--root", _root, "--alert", "Odd travel", "--has", "account", "--client", "acme", "--all", "--json"]);
        Assert.Equal(0, withAll.Code);
        var doc = JsonNode.Parse(withAll.Out)!.AsObject();
        Assert.Equal(2, (int)doc["matched"]!);
        Assert.Equal(1, (int)doc["matchedWhenOff"]!);
        Assert.Equal(3, doc["matches"]!.AsArray().Count);
        var offItem = doc["matches"]!.AsArray().Single(m => (string?)m!["id"] == "three")!;
        Assert.False((bool)offItem["enabled"]!);
        Assert.Equal("Off", (string?)offItem["effectiveMode"]);
        Assert.Equal("Execute", (string?)offItem["steps"]![0]!["execution"]);

        // When the client overall mode is DryRun, previewing an Off playbook via --all preserves the DryRun cap.
        Write("clients/beta/soar.config.json", Client("", mode: "DryRun"));
        var dryPreview = Run(["match", "--root", _root, "--alert", "Odd travel", "--has", "account", "--client", "beta", "--all"]);
        Assert.Equal(0, dryPreview.Code);
        Assert.Contains("dry-run  revoke-sessions on alice@contoso.com", dryPreview.Out, StringComparison.Ordinal);
        var dryJson = JsonNode.Parse(Run(["match", "--root", _root, "--alert", "Odd travel", "--has", "account", "--client", "beta", "--all", "--json"]).Out)!.AsObject();
        Assert.Equal("DryRun", (string?)dryJson["matches"]![0]!["steps"]![0]!["execution"]);
    }

    [Fact]
    public void Match_and_try_work_with_exported_incident_files_and_given_overrides()
    {
        var repoRoot = RepoRoot();
        var fixturePath = Path.Combine(repoRoot, "tests", "fixtures", "incidents", "identity-high.json");

        var matched = Run(["match", "--root", repoRoot, "--file", fixturePath, "--given", "time.businessHours=false", "--json"]);
        Assert.Equal(0, matched.Code);
        var matchDoc = JsonNode.Parse(matched.Out)!.AsObject();
        Assert.Contains(matchDoc["matches"]!.AsArray(), m => (string?)m!["id"] == "out-of-hours-high");

        var tried = Run(["try", "out-of-hours-high", "--root", repoRoot, "--file", fixturePath, "--given", "time.businessHours=false"]);
        Assert.Equal(0, tried.Code);
        Assert.Contains("Given: time.businessHours=false", tried.Out, StringComparison.Ordinal);
        Assert.Contains("does     notify-teams", tried.Out, StringComparison.Ordinal);
        Assert.Contains("Facts not passed with --given count as unknown here.", tried.Out, StringComparison.Ordinal);

        var triedJson = Run(["try", "out-of-hours-high", "--root", repoRoot, "--sample", "identity-high", "--given", "time.businessHours=false", "--json"]);
        Assert.Equal(0, triedJson.Code);
        var tryDoc = JsonNode.Parse(triedJson.Out)!.AsObject();
        Assert.Equal("out-of-hours-high", (string?)tryDoc["playbook"]);
        Assert.True((bool)tryDoc["results"]![0]!["runs"]!);
        Assert.Single(tryDoc["results"]![0]!["steps"]!.AsArray());
    }

    [Fact]
    public void ParseGiven_handles_all_fact_kinds_lookups_null_and_rejects_bad_values()
    {
        var parsed = Simulator.ParseGiven([
            "user.riskLevel=HIGH",
            "time.businessHours=false",
            "signIns.failures=12",
            "incident.usersWhoClickedCount=1.0",
            "incident.usersWhoOpenedCount=2.0",
            "user.roles=Global Administrator, Security Administrator",
            "user.department=",
            "user.jobTitle=null",
            "indicator.type=FILE",
            "lookup.refused.rows=4",
            "lookup.refused.Prompts=8",
            "lookup.refused.Missing=null",
        ]);

        Assert.Equal("high", parsed["user.riskLevel"].Items[0]);
        Assert.Equal("false", parsed["time.businessHours"].Items[0]);
        Assert.Equal("12", parsed["signIns.failures"].Items[0]);
        Assert.Equal("1", parsed["incident.usersWhoClickedCount"].Items[0]);
        Assert.Equal("2", parsed["incident.usersWhoOpenedCount"].Items[0]);
        Assert.Equal(["Global Administrator", "Security Administrator"], parsed["user.roles"].Items);
        Assert.True(parsed["user.department"].Known);
        Assert.Empty(parsed["user.department"].Items);
        Assert.False(parsed["user.jobTitle"].Known);
        Assert.Equal("file", parsed["indicator.type"].Items[0]);
        Assert.Equal("4", parsed["lookup.refused.rows"].Items[0]);
        Assert.Equal("8", parsed["lookup.refused.Prompts"].Items[0]);
        Assert.False(parsed["lookup.refused.Missing"].Known);

        Assert.Contains("Use fact=value", Assert.Throws<CliException>(() => Simulator.ParseGiven(["bad"])).Message, StringComparison.Ordinal);
        Assert.Contains("Did you mean \"user.riskLevel\"?", Assert.Throws<CliException>(() => Simulator.ParseGiven(["user.riskLevl=high"])).Message, StringComparison.Ordinal);
        Assert.Contains("yes or no", Assert.Throws<CliException>(() => Simulator.ParseGiven(["time.businessHours=maybe"])).Message, StringComparison.Ordinal);
        Assert.Contains("is a number", Assert.Throws<CliException>(() => Simulator.ParseGiven(["signIns.failures=1e3"])).Message, StringComparison.Ordinal);
        Assert.Contains("whole number", Assert.Throws<CliException>(() => Simulator.ParseGiven(["incident.usersWhoClickedCount=1.5"])).Message, StringComparison.Ordinal);
        Assert.Contains("whole number", Assert.Throws<CliException>(() => Simulator.ParseGiven(["incident.usersWhoOpenedCount=-1"])).Message, StringComparison.Ordinal);
        Assert.Contains("none, low, medium or high", Assert.Throws<CliException>(() => Simulator.ParseGiven(["user.riskLevel=severe"])).Message, StringComparison.Ordinal);
        Assert.Contains("ip, domain, url or file", Assert.Throws<CliException>(() => Simulator.ParseGiven(["indicator.type=hash"])).Message, StringComparison.Ordinal);
        Assert.Contains("whole number", Assert.Throws<CliException>(() => Simulator.ParseGiven(["lookup.refused.rows=-1"])).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Match_and_try_reject_invalid_options_conflicts_and_unsafe_files()
    {
        Write("playbooks/a-a.json", Playbook("a-a"));
        Write("bad.json", "{ not json");
        var symlink = Path.Combine(_root, "link.json");
        var target = Path.Combine(_root, "bad.json");
        File.CreateSymbolicLink(symlink, target);

        Assert.Contains("Say which incident to match", Run(["match", "--root", _root]).Err, StringComparison.Ordinal);
        Assert.Contains("only one of --alert, --sample or --file", Run(["match", "--root", _root, "--alert", "A", "--sample", "x"]).Err, StringComparison.Ordinal);
        Assert.Contains("only be used with --alert", Run(["match", "--root", _root, "--sample", "x", "--severity", "High"]).Err, StringComparison.Ordinal);
        Assert.Contains("--alert is empty", Run(["match", "--root", _root, "--alert", "   "]).Err, StringComparison.Ordinal);
        Assert.Contains("--severity must be", Run(["match", "--root", _root, "--alert", "A", "--severity", "Critical"]).Err, StringComparison.Ordinal);
        Assert.Contains("MITRE tactic", Run(["match", "--root", _root, "--alert", "A", "--tactic", "NotATactic"]).Err, StringComparison.Ordinal);
        Assert.Contains("isn't an entity kind", Run(["match", "--root", _root, "--alert", "A", "--has", "user"]).Err, StringComparison.Ordinal);
        Assert.Contains("only be given once", Run(["match", "--root", _root, "--alert", "A", "--alert", "B"]).Err, StringComparison.Ordinal);
        Assert.Contains("not both", Run(["try", "a-a", "--root", _root, "--sample", "x", "--file", "bad.json"]).Err, StringComparison.Ordinal);
        Assert.Contains("Not an incident file", Run(["match", "--root", _root, "--file", "playbooks"]).Err, StringComparison.Ordinal);
        Assert.Contains("Incident file not found", Run(["match", "--root", _root, "--file", "missing.json"]).Err, StringComparison.Ordinal);
        Assert.Contains("Symlinks aren't allowed", Run(["match", "--root", _root, "--file", symlink]).Err, StringComparison.Ordinal);
        Assert.Contains("Incident file bad.json", Run(["match", "--root", _root, "--file", "bad.json"]).Err, StringComparison.Ordinal);
        Assert.Contains("Invalid incident file path", Run(["match", "--root", _root, "--file", "bad\0.json"]).Err, StringComparison.Ordinal);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
