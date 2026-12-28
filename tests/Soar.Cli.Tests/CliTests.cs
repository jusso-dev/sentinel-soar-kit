using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli.Tests;

/// <summary>The checked-in playbooks, and the tool that checks, reviews and packages them.</summary>
public sealed class CliTests : IDisposable
{
    private const string Tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
    private readonly string _root = Directory.CreateTempSubdirectory("soar-cli-").FullName;

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }

    private static string Playbook(string id, string steps = """{ "do": "revoke-sessions" }""", string tests = """, "tests": [ { "name": "t", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "expect": { "automatic": ["revoke-sessions"] } } ]""", string trigger = """{ "alertNameContains": ["travel"] }""") =>
        $$"""{ "$schema": "x", "id": "{{id}}", "name": "{{id}}", "description": "D", "owner": "O", "trigger": {{trigger}}, "steps": [ {{steps}} ]{{tests}} }""";

    private static string Client(string playbooks, string mode = "Enforce", string extra = "") =>
        $$"""{ "client": "acme", "tenantId": "{{Tenant}}", "mode": "{{mode}}", "playbooks": { {{playbooks}} }{{extra}} }""";

    private PlaybookRepo Repo(Dictionary<string, string> files)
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

    // ----- What's in this repository -----

    [Fact]
    public void Every_playbook_in_the_library_is_valid_and_passes_its_own_tests()
    {
        var repo = PlaybookRepo.Load(RepoRoot());
        var tester = new PlaybookTester(repo.Root);
        Assert.NotEmpty(repo.Library);
        foreach (var file in repo.Library)
        {
            Assert.True(file.Issues.Count == 0, $"{file.Path}: {string.Join(" ", file.Issues)}");
            Assert.True(file.Playbook!.Tests.Count >= 3, $"{file.Path}: expected at least 3 tests, found {file.Playbook.Tests.Count}");
            Assert.Contains(file.Playbook.Tests, t => t.Runs);
            Assert.Contains(file.Playbook.Tests, t => !t.Runs);
            Assert.All(file.Playbook.Tests, t => Assert.Empty(tester.Run(file.Playbook, t).Problems));
            Assert.NotEmpty(Explainer.Explain(file.Playbook));
        }

        Assert.All(repo.Clients, c => Assert.Empty(c.Issues));
    }

    [Fact]
    public void Generated_files_are_current() =>
        Assert.All(Generated.Files(), f => Assert.Equal(f.Content, File.ReadAllText(Path.Combine(RepoRoot(), f.Path))));

    [Fact]
    public void The_docs_list_every_action_and_fact()
    {
        var docs = File.ReadAllText(Path.Combine(RepoRoot(), "docs", "playbooks.md"));
        Assert.All(PlaybookActions.All.Select(a => a.Name).Concat(PlaybookFacts.All.Select(f => f.Name)).Concat(LookupQuery.Variables.Select(v => v.Name)),
            n => Assert.Contains($"`{n}`", docs, StringComparison.Ordinal));
    }

    /// <summary>A workbook with a KQL mistake deploys fine and then shows an error to whoever opens it.</summary>
    [Fact]
    public void Workbook_queries_parse()
    {
        var workbook = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "infra", "workbooks", "soar-operations.json")))!;
        var queries = workbook["items"]!.AsArray().Select(i => (string?)i!["content"]!["query"]).OfType<string>().ToList();
        Assert.Equal(8, queries.Count);
        foreach (var query in queries)
        {
            var errors = Kusto.Language.KustoCode.Parse(query.Replace("{Playbook}", "'*'", StringComparison.Ordinal)).GetDiagnostics().Where(d => d.Severity == "Error");
            Assert.True(!errors.Any(), $"{string.Join("; ", errors.Select(e => e.Message))}\n{query}");
        }
    }

    /// <summary>Every built-in Hunting, Sentinel, and wrapped lookup KQL query must parse cleanly.</summary>
    [Fact]
    public void Built_in_kql_queries_parse()
    {
        var incident = new IncidentContext
        {
            IncidentArmId = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/incidents/inc-1",
            Accounts = [new("alice@contoso.com", "11111111-1111-1111-1111-111111111111")],
            Hosts = [new("device-1", "ws-01.contoso.com")],
            Indicators = [new(IndicatorType.IpAddress, "203.0.113.50")],
            MailMessages = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", "alice@contoso.com", "phish@evil.example", "Subject", ["Phish"], "Delivered")],
        };

        var queries = new[]
        {
            Soar.Core.Queries.HuntingQueries.SignIns("EntraIdSignInEvents", ["alice@contoso.com"], TimeSpan.FromDays(7)),
            Soar.Core.Queries.HuntingQueries.EmailCopies(["73ca4154-58d8-43d0-a890-08dc18c52e6d"], [("phish@evil.example", "Subject")], ["evil.example"], ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"], TimeSpan.FromHours(48), 500),
            Soar.Core.Queries.HuntingQueries.MessageArtefacts(["73ca4154-58d8-43d0-a890-08dc18c52e6d"], TimeSpan.FromHours(48)),
            Soar.Core.Queries.HuntingQueries.FilePrevalence(["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"], TimeSpan.FromDays(30)),
            Soar.Core.Queries.HuntingQueries.AttachmentOpens(["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"], TimeSpan.FromHours(48)),
            Soar.Core.Queries.HuntingQueries.UrlClicks(["73ca4154-58d8-43d0-a890-08dc18c52e6d"], TimeSpan.FromHours(48)),
            Soar.Core.Queries.SentinelQueries.RelatedIncidents("inc-1", ["Impossible travel"], ["alice@contoso.com"], TimeSpan.FromDays(7)),
            Soar.Core.Queries.SentinelQueries.AlertEntities(["d0d0d0d0-1161-4000-8000-000000001161"], TimeSpan.FromDays(14)),
            Soar.Core.Queries.SentinelQueries.AuditSummary(TimeSpan.FromDays(7)),
            Soar.Core.Queries.SentinelQueries.IncidentSummary(TimeSpan.FromDays(7)),
            Soar.Core.Queries.SentinelQueries.Health(TimeSpan.FromDays(7)),
            Soar.Core.Queries.SentinelQueries.BlocksEnding(30),
            LookupQuery.Build("SigninLogs | where tolower(UserPrincipalName) in (accounts) | count", incident),
        };

        foreach (var query in queries)
        {
            var errors = Kusto.Language.KustoCode.Parse(query).GetDiagnostics().Where(d => d.Severity == "Error").ToList();
            Assert.True(errors.Count == 0, $"{string.Join("; ", errors.Select(e => e.Message))}\n{query}");
        }
    }

    /// <summary>Every KQL query embedded in Bicep analytics rules, monitoring alerts, and dev test rules must parse cleanly.</summary>
    [Fact]
    public void Bicep_kql_queries_parse()
    {
        var rx = new System.Text.RegularExpressions.Regex(@"'''\r?\n(.*?)\r?\n'''", System.Text.RegularExpressions.RegexOptions.Singleline);
        var files = new (string Path, int ExpectedCount, Dictionary<string, string> Replacements)[]
        {
            (Path.Combine("infra", "modules", "sentinelAnalyticsRules.bicep"), 6, new()
            {
                ["__ACCOUNTS__"] = "[\"breakglass@contoso.com\"]",
                ["__ROLES__"] = "[\"62e90394-69f5-4237-9190-012177145e10\"]",
                ["__SCOPES__"] = "[\"Mail.\",\"offline_access\"]",
                ["__THRESHOLD__"] = "5",
            }),
            (Path.Combine("infra", "modules", "monitoringAlerts.bicep"), 2, new()
            {
                ["__APP_NAME__"] = "func-soar-test",
            }),
            (Path.Combine("infra", "dev", "testIncidents.bicep"), 1, new()
            {
                ["__FILTER__"] = "isempty(NetworkMessageId) and isempty(AppId)",
            }),
        };

        foreach (var (relPath, expectedCount, replacements) in files)
        {
            var bicep = File.ReadAllText(Path.Combine(RepoRoot(), relPath));
            var matches = rx.Matches(bicep);
            Assert.Equal(expectedCount, matches.Count);
            foreach (System.Text.RegularExpressions.Match m in matches)
            {
                var query = m.Groups[1].Value;
                foreach (var (k, v) in replacements)
                {
                    query = query.Replace(k, v, StringComparison.Ordinal);
                }

                var errors = Kusto.Language.KustoCode.Parse(query).GetDiagnostics().Where(d => d.Severity == "Error").ToList();
                Assert.True(errors.Count == 0, $"{relPath}: {string.Join("; ", errors.Select(e => e.Message))}\n{query}");
            }
        }
    }

    /// <summary>
    /// A card goes out whatever became of the other steps: in DryRun, before an approval, and for a protected account that's never
    /// touched. One that says "they have been signed out" is then wrong when it matters most.
    /// </summary>
    [Fact]
    public void Library_cards_dont_say_an_action_was_done()
    {
        var cards = Soar.Cli.PlaybookRepo.Load(RepoRoot()).Library.SelectMany(p => p.Playbook!.Steps.Where(s => s.Do == Soar.Core.Model.ActionNames.NotifyTeams)
            .Select(s => (p.Id, Message: s.With["message"][0]))).ToList();
        Assert.NotEmpty(cards);
        Assert.All(cards, c => Assert.DoesNotMatch(@"(?i)\b(has|have|had|was|is|are) (now |already )?(been )?(signed out|isolated|disabled|blocked|quarantined|deleted|removed|revoked|contained)\b", c.Message));
    }

    /// <summary>Monitoring alert log filters and analytics rule OAuth scopes must stay in sync with C# code.</summary>
    [Fact]
    public void Bicep_alerts_and_high_risk_scopes_match_code()
    {
        var alertsBicep = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", "monitoringAlerts.bicep"));
        var blobSource = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Soar.Clients", "Content", "BlobPlaybookSource.cs"));
        var phrases = System.Text.RegularExpressions.Regex.Matches(alertsBicep, @"Message has ""([^""]+)""")
            .Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(3, phrases.Count);
        Assert.All(phrases, phrase => Assert.Contains(phrase, blobSource, StringComparison.Ordinal));

        var rulesBicep = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", "sentinelAnalyticsRules.bicep"));
        var block = System.Text.RegularExpressions.Regex.Match(rulesBicep, @"param highRiskScopes array = \[(.*?)\]", System.Text.RegularExpressions.RegexOptions.Singleline);
        Assert.True(block.Success);
        var bicepScopes = System.Text.RegularExpressions.Regex.Matches(block.Groups[1].Value, @"'([^']+)'")
            .Select(m => m.Groups[1].Value).ToList();
        Assert.NotEmpty(bicepScopes);

        Assert.All(bicepScopes, s => Assert.True(Soar.Core.Enrichment.OAuthGrantEnrichmentSource.IsHighRisk(s), $"Bicep scope '{s}' isn't treated as high risk in C#."));
        Assert.All(Soar.Core.Enrichment.OAuthGrantEnrichmentSource.HighRiskScopes, c =>
            Assert.True(bicepScopes.Any(b => b.EndsWith('.') ? c.StartsWith(b, StringComparison.OrdinalIgnoreCase) : c.Equals(b, StringComparison.OrdinalIgnoreCase)),
                $"C# high-risk scope '{c}' isn't covered by highRiskScopes in sentinelAnalyticsRules.bicep."));
    }

    // ----- Checking -----

    [Fact]
    public void A_failing_test_says_what_would_happen_instead()
    {
        var file = PlaybookRepo.ReadPlaybook("playbooks/a-a.json", Playbook("a-a").Replace("[\"revoke-sessions\"]", "[]", StringComparison.Ordinal));
        var outcome = new PlaybookTester(_root).Run(file.Playbook!, file.Playbook!.Tests[0]);
        Assert.False(outcome.Passed);
        Assert.Equal("Expected automatically: nothing. It would do: revoke-sessions.", outcome.Problems[0]);
    }

    [Theory]
    [InlineData("SigninLogs | wher x == 1", "line 1")]
    [InlineData("SigninLogs\\n| summarize count(", "line 2")]
    public void Kql_mistakes_are_caught_with_the_authors_line_number(string query, string expected)
    {
        var json = Playbook("a-a").Replace("\"steps\"", $"\"lookups\": [ {{ \"name\": \"x\", \"source\": \"sentinel\", \"query\": \"{query}\" }} ], \"steps\"", StringComparison.Ordinal);
        var issue = Assert.Single(PlaybookRepo.ReadPlaybook("playbooks/a-a.json", json).Issues, i => !i.IsWarning);
        Assert.Contains(expected, issue.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\"b-b\": \"Enforce\"", "There's no playbook called \"b-b\"")]
    [InlineData("\"a-a\": \"On\"", "The mode must be")]
    [InlineData("\"a-a\": \"3\"", "The mode must be")]
    [InlineData("\"untested\": \"Enforce\"", "has no tests, so it can't run in Enforce")]
    public void Mistakes_in_a_clients_list_are_errors(string playbooks, string expected)
    {
        var repo = Repo(new() { ["playbooks/a-a.json"] = Playbook("a-a"), ["playbooks/untested.json"] = Playbook("untested", tests: ""), ["clients/acme/soar.config.json"] = Client(playbooks) });
        Assert.Contains(expected, Assert.Single(repo.Clients[0].Issues).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_file_name_and_id_must_match() =>
        Assert.Contains("Make them the same", string.Join(" ", PlaybookRepo.ReadPlaybook("playbooks/other.json", Playbook("a-a")).Issues), StringComparison.Ordinal);

    [Fact]
    public void Client_config_with_non_object_playbooks_or_non_string_fields_reports_error_cleanly()
    {
        var client = PlaybookRepo.ParseClient("clients/acme/soar.config.json", "acme",
            """{ "tenantId": 123, "mode": true, "playbooks": ["a-a"] }""", [], []);
        var issue = Assert.Single(client.Issues);
        Assert.Contains("must be an object", issue.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("impossible-travel", true)]
    [InlineData("../escape", false)]
    [InlineData("respond-custom", false)]
    [InlineData("BadCase", false)]
    [InlineData("a$1", false)]
    public void Playbook_id_validation_rejects_traversal_and_reserved_names(string id, bool expected) =>
        Assert.Equal(expected, PlaybookReader.IsValidId(id));

    [Theory]
    [InlineData("-5")]
    [InlineData("999999")]
    public void Playbook_tester_clamps_extreme_click_counts(string count)
    {
        var tests = $$$""", "tests": [ { "name": "t", "incident": { "alertName": "Odd travel", "accounts": ["a@contoso.com"] }, "given": { "incident.usersWhoClickedCount": {{{count}}} }, "expect": { "automatic": ["revoke-sessions"] } } ]""";
        var file = PlaybookRepo.ReadPlaybook("playbooks/a-a.json", Playbook("a-a", tests: tests));
        var outcome = new PlaybookTester(_root).Run(file.Playbook!, file.Playbook!.Tests[0]);
        Assert.True(outcome.Passed, string.Join(" ", outcome.Problems));
    }

    // ----- Bundling -----

    [Fact]
    public void A_bundle_has_only_what_the_client_switched_on_and_its_own_copy_wins()
    {
        var repo = Repo(new()
        {
            ["playbooks/a-a.json"] = Playbook("a-a"),
            ["playbooks/b-b.json"] = Playbook("b-b"),
            ["playbooks/c-c.json"] = Playbook("c-c"),
            ["clients/acme/playbooks/a-a.json"] = Playbook("a-a", """{ "do": "revoke-sessions", "because": "acme's own" }"""),
            ["clients/acme/soar.config.json"] = Client("\"a-a\": \"Enforce\", \"b-b\": \"Off\""),
        });
        var json = Bundler.Build(repo, "acme", "c1");
        var set = PlaybookBundle.Read(json, Tenant, out _)!;

        var only = Assert.Single(set.Playbooks);
        Assert.Equal(("a-a", SoarMode.Enforce, "acme's own"), (only.Definition.Id, only.Mode, only.Definition.Steps[0].Because));
        Assert.DoesNotContain("\"tests\"", json, StringComparison.Ordinal);
        Assert.Equal(json, Bundler.Build(repo, "acme", "c1"));
    }

    [Fact]
    public void A_bundle_with_a_mistake_in_it_isnt_built()
    {
        var repo = Repo(new() { ["playbooks/a-a.json"] = Playbook("a-a", """{ "do": "nope" }"""), ["clients/acme/soar.config.json"] = Client("\"a-a\": \"DryRun\"") });
        Assert.Contains("no action called", Assert.Throws<CliException>(() => Bundler.Build(repo, "acme", "c")).Message, StringComparison.Ordinal);
        Assert.Throws<CliException>(() => Bundler.Build(repo, "nobody", "c"));
    }

    // ----- Pull request review -----

    private string Review(Dictionary<string, string> now, Dictionary<string, string> before)
    {
        var repo = Repo(now);
        return Reviewer.Review(repo, [.. now.Keys.Concat(before.Keys).Distinct().Where(k => now.GetValueOrDefault(k) != before.GetValueOrDefault(k))],
            p => before.GetValueOrDefault(p), new PlaybookTester(_root));
    }

    [Fact]
    public void Review_warns_about_a_change_that_is_live_somewhere()
    {
        var client = Client("\"a-a\": \"Enforce\"");
        var text = Review(
            new() { ["playbooks/a-a.json"] = Playbook("a-a"), ["clients/acme/soar.config.json"] = client },
            new() { ["playbooks/a-a.json"] = Playbook("a-a", """{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } }"""), ["clients/acme/soar.config.json"] = client });
        Assert.Contains("Changed playbook: a-a", text, StringComparison.Ordinal);
        Assert.Contains("is live (Enforce) for acme", text, StringComparison.Ordinal);
        // The condition was removed, so it now acts on everyone.
        Assert.Contains("now does `revoke-sessions` without asking", text, StringComparison.Ordinal);
        Assert.Contains("**Tests**: 1 of 1 pass.", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_warns_about_automatic_closes_and_changed_conditions()
    {
        const string Close = """{ "do": "close-incident", "when": { "fact": "incident.relatedCount", "atMost": 0 }, "with": { "classification": "BenignPositive", "comment": "c" } }""";
        static string Risk(string level) => $$"""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "{{level}}" } }""";
        string Warnings(string before, string after) => Review(new() { ["playbooks/a-a.json"] = Playbook("a-a", after, tests: "") }, new() { ["playbooks/a-a.json"] = Playbook("a-a", before, tests: "") });

        Assert.Contains("now does `close-incident` without asking", Warnings(Risk("high"), Close), StringComparison.Ordinal);
        Assert.Contains("does `revoke-sessions` without asking anyone, and when it does has changed", Warnings(Risk("high"), Risk("low")), StringComparison.Ordinal);
        Assert.DoesNotContain("without asking", Warnings(Risk("high"), Risk("high") + " "), StringComparison.Ordinal);
    }

    [Fact]
    public void Review_explains_client_changes_and_flags_the_risky_ones()
    {
        var text = Review(
            new() { ["playbooks/a-a.json"] = Playbook("a-a"), ["clients/acme/soar.config.json"] = Client("\"a-a\": \"Enforce\"", extra: ", \"allowlist\": { \"domains\": [\"x.com\"] }, \"pilot\": { \"enabled\": false }, \"actions\": { \"DisableUser\": { \"mode\": \"Auto\" } }, \"noiseReduction\": { \"enabled\": true }") },
            new() { ["playbooks/a-a.json"] = Playbook("a-a"), ["clients/acme/soar.config.json"] = Client("", "DryRun") });
        Assert.Contains("Mode: DryRun → **Enforce**", text, StringComparison.Ordinal);
        Assert.Contains("Playbook a-a: Off → **Enforce**", text, StringComparison.Ordinal);
        Assert.Contains("goes straight to Enforce", text, StringComparison.Ordinal);
        Assert.Contains("`allowlist` changed. It's one of the kit's safety settings", text, StringComparison.Ordinal);
        Assert.Contains("`pilot` changed. It's one of the kit's safety settings", text, StringComparison.Ordinal);
        Assert.Contains("`actions` changed. It's one of the kit's safety settings", text, StringComparison.Ordinal);
        Assert.Contains("`noiseReduction` changed. It's one of the kit's safety settings", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_warns_when_automatic_playbook_changes_target_trigger_or_lookup()
    {
        var beforeTarget = Playbook("a-a", """{ "do": "revoke-sessions", "to": "usersWhoClicked" }""", tests: "");
        var afterTarget = Playbook("a-a", """{ "do": "revoke-sessions", "to": "accounts" }""", tests: "");
        Assert.Contains("now does `revoke-sessions` without asking", Review(new() { ["playbooks/a-a.json"] = afterTarget }, new() { ["playbooks/a-a.json"] = beforeTarget }), StringComparison.Ordinal);

        var beforeTrigger = Playbook("a-a", tests: "", trigger: """{ "alertNameContains": ["travel"], "severity": ["High"] }""");
        var afterTrigger = Playbook("a-a", tests: "", trigger: """{ "alertNameContains": ["travel"] }""");
        Assert.Contains("its trigger changed", Review(new() { ["playbooks/a-a.json"] = afterTrigger }, new() { ["playbooks/a-a.json"] = beforeTrigger }), StringComparison.Ordinal);

        var beforeLookup = Playbook("a-a", tests: "").Replace("\"steps\"", "\"lookups\": [ { \"name\": \"q\", \"source\": \"sentinel\", \"query\": \"SigninLogs | where ResultType == '500121' | count\" } ], \"steps\"", StringComparison.Ordinal);
        var afterLookup = beforeLookup.Replace("500121", "0", StringComparison.Ordinal);
        Assert.Contains("a lookup query changed", Review(new() { ["playbooks/a-a.json"] = afterLookup }, new() { ["playbooks/a-a.json"] = beforeLookup }), StringComparison.Ordinal);
    }

    [Fact]
    public void Review_summarizes_release_file_changes_and_flags_risky_update_policies()
    {
        const string Before = """{ "updates": { "automatic": true, "allow": "minor", "merge": "review" }, "environments": { "prod": { "version": "v1.2.0" } } }""";
        const string After = """{ "updates": { "automatic": true, "allow": "major", "merge": "automatic" }, "environments": { "prod": { "version": "v2.0.0" } } }""";
        var text = Review(
            new() { ["clients/acme/release.json"] = After },
            new() { ["clients/acme/release.json"] = Before });

        Assert.Contains("### Release: acme", text, StringComparison.Ordinal);
        Assert.Contains("Environment `prod`: v1.2.0 → **v2.0.0**", text, StringComparison.Ordinal);
        Assert.Contains("jumps a major version", text, StringComparison.Ordinal);
        Assert.Contains("updates.merge: automatic", text, StringComparison.Ordinal);
        Assert.Contains("updates.allow: major", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Review_copes_with_new_broken_and_removed_playbooks()
    {
        var text = Review(new() { ["playbooks/new-one.json"] = Playbook("new-one", """{ "do": "nope" }""") }, new() { ["playbooks/gone.json"] = Playbook("gone") });
        Assert.Contains("New playbook: new-one", text, StringComparison.Ordinal);
        Assert.Contains("It has mistakes", text, StringComparison.Ordinal);
        Assert.Contains("Removed: gone", text, StringComparison.Ordinal);
        Assert.StartsWith(Reviewer.Marker, text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("playbooks/a.json", true)]
    [InlineData("clients/acme/playbooks/a.json", true)]
    [InlineData("playbooks/catalog.json", false)]
    [InlineData("clients/acme/soar.config.json", false)]
    [InlineData("playbooks/README.md", false)]
    public void Knows_a_playbook_file(string path, bool expected) => Assert.Equal(expected, Reviewer.IsPlaybook(path));

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
