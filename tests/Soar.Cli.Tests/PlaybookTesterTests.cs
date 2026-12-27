using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli.Tests;

public sealed class PlaybookTesterTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("soar-tester-").FullName;

    private static string Playbook(string trigger, string steps, string tests) =>
        $$"""{ "$schema": "x", "id": "test-pb", "name": "Test PB", "description": "D", "owner": "O", "trigger": {{trigger}}, "steps": [ {{steps}} ], "tests": [ {{tests}} ] }""";

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("../outside")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("missing")]
    public void Sample_rejects_traversal_and_missing_names(string name)
    {
        Directory.CreateDirectory(Path.Combine(_root, "tests", "fixtures", "incidents"));
        var tester = new PlaybookTester(_root);
        Assert.Contains("no sample incident", Assert.Throws<CliException>(() => tester.Sample(name)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Sample_rejects_symlink_oversized_and_malformed_fixtures()
    {
        var dir = Path.Combine(_root, "tests", "fixtures", "incidents");
        Directory.CreateDirectory(dir);
        var outside = Path.Combine(_root, "secret.json");
        File.WriteAllText(outside, "{}");
        File.CreateSymbolicLink(Path.Combine(dir, "linked.json"), outside);
        File.WriteAllText(Path.Combine(dir, "huge.json"), new string(' ', (int)PlaybookRepo.MaxFileBytes + 5));
        File.WriteAllText(Path.Combine(dir, "bad.json"), "{ invalid");

        var tester = new PlaybookTester(_root);
        // Symlinked fixtures are excluded from enumeration too.
        Assert.DoesNotContain("linked", tester.Samples);
        Assert.Contains("Symlinks aren't allowed", Assert.Throws<CliException>(() => tester.Sample("linked")).Message, StringComparison.Ordinal);
        Assert.Contains("exceeds the", Assert.Throws<CliException>(() => tester.Sample("huge")).Message, StringComparison.Ordinal);
        Assert.Contains("Sample bad:", Assert.Throws<CliException>(() => tester.Sample("bad")).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_reports_trigger_mismatch_and_missing_sample_and_null_incident()
    {
        var pb = PlaybookReader.Read(Playbook(
            """{ "alertNameContains": ["travel"] }""",
            """{ "do": "revoke-sessions" }""",
            """
            { "name": "should-run", "incident": { "alertName": "Other alert" }, "expect": { "runs": true } },
            { "name": "should-not-run", "incident": { "alertName": "Odd travel" }, "expect": { "runs": false } },
            { "name": "bad-sample", "incident": "does-not-exist", "expect": { "runs": true } }
            """)).Playbook!;

        var tester = new PlaybookTester(_root);
        var r0 = tester.Run(pb, pb.Tests[0]);
        Assert.False(r0.Passed);
        Assert.Contains("trigger doesn't match", r0.Problems[0], StringComparison.Ordinal);

        var r1 = tester.Run(pb, pb.Tests[1]);
        Assert.False(r1.Passed);
        Assert.Contains("trigger matches", r1.Problems[0], StringComparison.Ordinal);

        var r2 = tester.Run(pb, pb.Tests[2]);
        Assert.False(r2.Passed);
        Assert.Contains("no sample incident", r2.Problems[0], StringComparison.Ordinal);

        var emptyTest = new PlaybookTest("empty", null, null, new Dictionary<string, FactValue>(), true, [], []);
        var r3 = tester.Run(pb, emptyTest);
        Assert.False(r3.Passed);
        Assert.Contains("neither an inline incident nor a sample", r3.Problems[0], StringComparison.Ordinal);
    }

    [Fact]
    public void Build_populates_all_entity_types_and_multi_alert_focus_gates_actions()
    {
        var inc = PlaybookTester.Build(new PlaybookTestIncident
        {
            AlertName = "Multi entity alert",
            Severity = IncidentSeverity.High,
            Products = ["Microsoft Defender for Endpoint", "Microsoft Defender for Office 365"],
            Tactics = ["Execution"],
            Tags = ["vip"],
            Accounts = ["alice@contoso.com"],
            Devices = ["ws-0042"],
            Ips = ["203.0.113.10"],
            Domains = ["bad.example"],
            Urls = ["https://bad.example/a"],
            Files = ["87662bc3d60e4200ceaf7aae249d1c343f4b83c9", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"],
            Emails = [new("phish@bad.example", "alice@contoso.com", "Invoice", ["Phish"])],
        });

        Assert.Equal(2, inc.Alerts.Count);
        Assert.Single(inc.Accounts);
        Assert.Single(inc.Hosts);
        Assert.Equal(5, inc.Indicators.Count);
        Assert.Contains(inc.Indicators, i => i.Type == IndicatorType.FileSha1);
        Assert.Contains(inc.Indicators, i => i.Type == IndicatorType.FileSha256);
        Assert.Single(inc.MailMessages);

        // When only one of two alerts matches the trigger, PlanRules.ForFocus runs and forces approval.
        var pb = PlaybookReader.Read(Playbook(
            """{ "products": ["Microsoft Defender for Endpoint"] }""",
            """{ "do": "revoke-sessions" }""",
            """{ "name": "t", "incident": { "alertName": "x", "products": ["Microsoft Defender for Endpoint"], "accounts": ["alice@contoso.com"] }, "expect": { "automatic": ["revoke-sessions"] } }""")).Playbook!;

        var plan = new PlaybookTester(_root).Plan(pb, inc);
        Assert.Single(plan.ApprovalSteps, s => s.ActionName == ActionNames.RevokeSessions);
    }

    [Fact]
    public void Pretend_handles_unknown_click_count_and_approval_mismatch_includes_notes()
    {
        var pb = PlaybookReader.Read(Playbook(
            """{ "alertNameContains": ["phish"] }""",
            """{ "do": "revoke-sessions", "to": "usersWhoClicked" }""",
            """
            { "name": "unknown-clicks", "incident": { "alertName": "Phish", "emails": [ { "from": "a@bad.example", "to": "b@contoso.com", "subject": "Hi" } ] }, "given": { "incident.usersWhoClickedCount": null }, "expect": { "automatic": ["revoke-sessions"] } },
            { "name": "two-clicks", "incident": { "alertName": "Phish", "emails": [ { "from": "a@bad.example", "to": "b@contoso.com", "subject": "Hi" } ] }, "given": { "incident.usersWhoClickedCount": 2 }, "expect": { "automatic": ["revoke-sessions"] } }
            """)).Playbook!;

        var tester = new PlaybookTester(_root);
        var unknown = tester.Run(pb, pb.Tests[0]);
        Assert.False(unknown.Passed);
        Assert.Contains(unknown.Problems, p => p.Contains("Note:", StringComparison.Ordinal));

        var known = tester.Run(pb, pb.Tests[1]);
        Assert.True(known.Passed, string.Join(" ", known.Problems));
    }

    // These act on the tester's made-up inbox rules and app consents, which must keep passing the planner's own checks.
    [Theory]
    [InlineData("delete-inbox-rule")]
    [InlineData("revoke-oauth-grant")]
    public void Pretend_findings_survive_the_planner(string action)
    {
        var pb = PlaybookReader.Read(Playbook(
            """{ "everyIncident": true }""",
            $$"""{ "do": "{{action}}" }""",
            $$"""{ "name": "t", "incident": { "alertName": "x", "accounts": ["alice@contoso.com", "bob@contoso.com"] }, "expect": { "approval": ["{{action}}"] } }""")).Playbook!;

        var result = new PlaybookTester(_root).Run(pb, pb.Tests[0]);
        Assert.True(result.Passed, string.Join(" ", result.Problems));
        Assert.Equal(2, new PlaybookTester(_root).Plan(pb, PlaybookTester.Build(pb.Tests[0].Incident!)).ApprovalSteps.Count());
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
