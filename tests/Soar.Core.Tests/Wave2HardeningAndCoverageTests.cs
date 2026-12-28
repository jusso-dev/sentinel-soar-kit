using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Soar.Core;
using Soar.Core.Abstractions;
using Soar.Core.Actions;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Devices;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Indicators;
using Soar.Core.Actions.Users;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.Queries;
using Soar.Core.Reporting;
using Soar.Core.Reports;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests;

public class LookupQueryHardeningTests
{
    [Fact]
    public void Backslash_before_newline_cannot_hide_command_inside_single_line_string()
    {
        var query = "SecurityEvent | where Message == \"\\\n; .drop table T\n\"";
        var problems = LookupQuery.Check(query).ToList();
        Assert.Contains(problems, p => p.Contains("management command", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Backslash_before_newline_cannot_hide_external_call_inside_string()
    {
        var query = "SecurityEvent | where Message == \"\\\n| union cluster('evil').database('db').T\n\"";
        var problems = LookupQuery.Check(query).ToList();
        Assert.Contains(problems, p => p.Contains("cluster", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Verbatim_string_cannot_span_newlines_to_hide_commands_or_external_calls()
    {
        var query = "SecurityEvent | where Message == @\"unclosed\n| union cluster('evil').database('db').T\n| where X == @\"closed\"";
        var problems = LookupQuery.Check(query).ToList();
        Assert.Contains(problems, p => p.Contains("cluster", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Multiline_backtick_and_tilde_strings_and_escaped_verbatim_quotes_are_masked()
    {
        var query = """
            SecurityEvent
            | where A == ```cluster('in-string')```
            | where B == ~~~.drop table X~~~
            | where C == @"escaped ""cluster('ok')"" text"
            | where D == "escaped \"quote\" ok"
            """;
        Assert.Empty(LookupQuery.Check(query));
    }

    [Fact]
    public void Check_rejects_comments_only_oversized_control_statements_plugins_and_shadowing()
    {
        Assert.Empty(LookupQuery.Check("   "));
        Assert.Contains(LookupQuery.Check("// just a comment"), p => p.Contains("nothing to run", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check(new string('a', LookupQuery.MaxLength + 1)), p => p.Contains("characters", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check("SecurityEvent;"), p => p.Contains("semicolon", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check(".show tables"), p => p.Contains("management command", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check("SecurityEvent; SigninLogs"), p => p.Contains("Only let statements", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check("set query_results_cache_max_age = time(5m); SecurityEvent"), p => p.Contains("set, alias, declare, or restrict", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check("SecurityEvent | evaluate python()"), p => p.Contains("python plugin", StringComparison.Ordinal));
        Assert.Contains(LookupQuery.Check("SecurityEvent | evaluate [bad]"), p => p.Contains("without one of the allowed plugins", StringComparison.Ordinal));
        Assert.Empty(LookupQuery.Check("SecurityEvent | evaluate hint.distribution=per_node bag_unpack(d)"));
        Assert.Contains(LookupQuery.Check("let accounts = dynamic([]); SecurityEvent"), p => p.Contains("accounts", StringComparison.Ordinal));
    }

    [Fact]
    public void Variables_and_build_guard_null_and_bind_every_incident_variable()
    {
        var incident = Fixtures.Incident("phish-malicious") with
        {
            Accounts = [new(Kit.AliceUpn, Kit.AliceId)],
            Hosts = [new(Kit.Workstation, "ws-01.contoso.com")],
            Indicators =
            [
                new(IndicatorType.IpAddress, "198.51.100.1"),
                new(IndicatorType.DomainName, "evil.example"),
                new(IndicatorType.Url, "https://evil.example/a"),
                new(IndicatorType.FileSha256, new string('a', 64)),
            ],
        };

        Assert.Throws<ArgumentNullException>(() => LookupQuery.VariablesIn(null!));
        Assert.Throws<ArgumentNullException>(() => LookupQuery.Build(null!, incident));
        Assert.Throws<ArgumentNullException>(() => LookupQuery.Build("T", null!));

        var q = "T | where a in (accounts) and b in (accountIds) and c in (devices) and d in (deviceNames) and e in (ips) and f in (domains) and g in (urls) and h in (files) and i in (senders) and j in (messageIds)";
        var used = LookupQuery.VariablesIn(q);
        Assert.Equal(10, used.Count);

        var built = LookupQuery.Build(q, incident);
        Assert.Contains("let accounts =", built, StringComparison.Ordinal);
        Assert.Contains("let messageIds =", built, StringComparison.Ordinal);
        Assert.EndsWith("| take 1001", built, StringComparison.Ordinal);
    }
}

public class PlaybookReaderAndBundleHardeningTests
{
    private const string ValidPlaybook = """
        {
          "id": "demo-pb",
          "name": "Demo playbook",
          "description": "Tests reader branches",
          "owner": "SOC",
          "trigger": { "alertNameContains": ["Impossible travel"] },
          "steps": [
            { "do": "revoke-sessions", "because": "Contain" }
          ]
        }
        """;

    [Fact]
    public void Read_null_json_returns_invalid_result_and_is_valid_id_checks_reserved()
    {
        var read = PlaybookReader.Read((string)null!);
        Assert.False(read.Valid);
        Assert.NotEmpty(read.Errors);

        Assert.True(PlaybookReader.IsValidId("impossible-travel"));
        Assert.False(PlaybookReader.IsValidId(null));
        Assert.False(PlaybookReader.IsValidId(""));
        Assert.False(PlaybookReader.IsValidId("respond-custom"));
        Assert.False(PlaybookReader.IsValidId("rollback"));
        Assert.False(PlaybookReader.IsValidId("catalog"));
        Assert.False(PlaybookReader.IsValidId("Bad_Id"));

        Assert.Contains("warning:", new PlaybookIssue("", "msg", IsWarning: true).ToString(), StringComparison.Ordinal);
        Assert.Contains("error: step 1:", new PlaybookIssue("step 1", "msg", IsWarning: false).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Playbooks_unavailable_exception_constructors_preserve_message_and_inner()
    {
        Assert.NotNull(new PlaybooksUnavailableException());
        Assert.Equal("down", new PlaybooksUnavailableException("down").Message);
        var inner = new InvalidOperationException("boom");
        var ex = new PlaybooksUnavailableException("wrapped", inner);
        Assert.Same(inner, ex.InnerException);
    }

    [Fact]
    public void Playbook_bundle_guards_empty_oversized_missing_list_blank_commit_and_bad_entries()
    {
        Assert.Null(PlaybookBundle.Read("", Kit.TenantId, out var emptyErr));
        Assert.Contains("empty", emptyErr, StringComparison.OrdinalIgnoreCase);

        Assert.Null(PlaybookBundle.Read(null!, Kit.TenantId, out var nullErr));
        Assert.Contains("empty", nullErr, StringComparison.OrdinalIgnoreCase);

        var oversized = new string(' ', PlaybookBundle.MaxBytes + 1);
        Assert.Null(PlaybookBundle.Read(oversized, Kit.TenantId, out var bigErr));
        Assert.Contains("larger than", bigErr, StringComparison.OrdinalIgnoreCase);

        var noList = $$"""{"formatVersion":1,"tenantId":"{{Kit.TenantId}}","commit":"   "}""";
        Assert.Null(PlaybookBundle.Read(noList, Kit.TenantId, out var listErr));
        Assert.Contains("no list", listErr, StringComparison.OrdinalIgnoreCase);

        var mixed = $$"""
            {
              "formatVersion": 1,
              "tenantId": "{{Kit.TenantId}}",
              "commit": "   ",
              "playbooks": [
                { "mode": "Enforce", "definition": {{ValidPlaybook}} },
                { "mode": "Enforce", "definition": {{ValidPlaybook}} },
                { "mode": "Off", "definition": { "id": "off-pb", "name": "Off", "description": "d", "owner": "o", "trigger": { "everyIncident": true }, "steps": [{ "do": "revoke-sessions" }] } },
                { "mode": "BadMode", "definition": {} },
                { "mode": "Enforce", "definition": { "id": "bad-pb" } }
              ]
            }
            """;
        var set = PlaybookBundle.Read(mixed, Kit.TenantId, out var err);
        Assert.Null(err);
        Assert.NotNull(set);
        Assert.Equal("unknown", set!.Commit);
        Assert.Single(set.Playbooks);
        Assert.Equal(3, set.Rejected.Count);
    }

    [Fact]
    public void Playbook_reader_rejects_empty_query_arrays_blank_sample_non_object_expect_and_bad_netbios_device()
    {
        var json = """
            {
              "id": "bad-checks",
              "name": "Bad checks",
              "description": "d",
              "owner": "SOC",
              "trigger": { "alertNameContains": ["Impossible travel"] },
              "lookups": [
                { "name": "emptyArr", "source": "sentinel", "query": [], "show": false },
                { "name": "blankArr", "source": "sentinel", "query": ["   "], "show": false }
              ],
              "steps": [
                { "do": "revoke-sessions", "when": { "fact": "lookup.emptyArr.rows", "atLeast": 1 } }
              ],
              "tests": [
                {
                  "name": "bad test",
                  "incident": "   ",
                  "given": { "user.riskLevel": null, "lookup.emptyArr.rows": 1 },
                  "expect": "not-an-object"
                },
                {
                  "name": "bad device and expect",
                  "incident": {
                    "alertName": "Impossible travel",
                    "devices": ["-badhost", "badhost-", "ok-host"],
                    "files": ["not-a-hash", "66ff8abe7238aa19d0c718e03096f23efc6dce95"],
                    "emails": [{ "from": "a@b.com", "to": "c@d.com", "subject": "hi", "verdict": ["Phish"] }]
                  },
                  "expect": { "runs": false, "automatic": ["isolate-device"] }
                }
              ]
            }
            """;

        var read = PlaybookReader.Read(json);
        Assert.False(read.Valid);
        Assert.Contains(read.Errors, e => e.Message.Contains("\"query\" is empty", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("\"incident\" is empty", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("\"expect\" must be an object", StringComparison.Ordinal));
        Assert.DoesNotContain(read.Errors, e => e.Message.Contains("\"expect\" is missing", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("-badhost", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("badhost-", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("not-a-hash", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("no step does that", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("\"runs\" is false", StringComparison.Ordinal));
        // Unused hidden lookup warning on blankArr, while emptyArr IS used in steps.
        Assert.Contains(read.Issues, i => i.IsWarning && i.Where == "lookup blankArr");
        Assert.DoesNotContain(read.Issues, i => i.IsWarning && i.Where == "lookup emptyArr");
    }

    [Fact]
    public void Playbook_reader_preserves_large_integer_precision_in_condition_values()
    {
        var json = """
            {
              "id": "big-num",
              "name": "Big number",
              "description": "d",
              "owner": "SOC",
              "trigger": { "everyIncident": true },
              "lookups": [{ "name": "q", "source": "sentinel", "query": ["SecurityEvent"], "show": false }],
              "steps": [{ "do": "revoke-sessions", "when": { "fact": "incident.number", "is": 9007199254740993 } }]
            }
            """;
        var read = PlaybookReader.Read(json);
        Assert.True(read.Valid, string.Join("; ", read.Errors));
        var cond = Assert.IsType<FactCondition>(read.Playbook!.Steps[0].When);
        Assert.Equal("9007199254740993", cond.Values[0]);
    }

    [Fact]
    public void Playbook_reader_reports_validation_errors_for_limits_conditions_and_invalid_types()
    {
        var json = """
            {
              "id": "edge-errors",
              "name": "Edge errors",
              "description": "d",
              "owner": "SOC",
              "trigger": { "everyIncident": "yes", "severity": ["Bogus"] },
              "lookups": [
                { "name": "a", "source": "sentinel", "query": "T", "lookbackHours": 9999 },
                { "name": "b", "source": "sentinel", "query": "T" },
                { "name": "c", "source": "sentinel", "query": "T" },
                { "name": "d", "source": "sentinel", "query": "T" },
                { "name": "e", "source": "sentinel", "query": "T" },
                { "name": "e", "source": "sentinel", "query": "T" }
              ],
              "steps": [
                {
                  "do": "notify-teams",
                  "approval": "required",
                  "ifUnknown": "ask",
                  "with": { "message": "ok", "priority": "not-bool", "emailTo": ["bad-addr"] },
                  "when": { "not": { "not": { "not": { "not": { "fact": "incident.severity", "is": "High" } } } } }
                },
                {
                  "do": "revoke-sessions",
                  "when": [
                    { "fact": "incident.severity", "atLeast": ["Low", "High"] },
                    { "fact": "indicator.type", "is": "bogus" },
                    { "fact": "lookup.a.rows", "is": "not-num" },
                    { "fact": "incident.severity", "is": {} },
                    { "anyOf": "not-array" }
                  ]
                }
              ],
              "limits": { "maxRunsPerHour": 0, "approvalMinutes": 99999 },
              "tests": [
                { "name": "bad given", "incident": "identity-high", "given": "not-obj", "expect": { "runs": true } }
              ]
            }
            """;
        var read = PlaybookReader.Read(json);
        Assert.False(read.Valid);
        Assert.Contains(read.Errors, e => e.Message.Contains("must be true or false", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("At most 5 lookups", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("Two lookups are called", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("whole number", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("nested too deeply", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("takes one value", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("indicator.type is one of", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("is a number", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("must be a list of conditions", StringComparison.Ordinal));
        Assert.Contains(read.Errors, e => e.Message.Contains("\"given\" must be facts", StringComparison.Ordinal));
    }

    [Fact]
    public void Playbook_reader_covers_remaining_trigger_step_with_and_condition_validation_branches()
    {
        // titleContains rejection.
        var titleRes = PlaybookReader.Read("""
            {
              "id": "bad-title", "name": "n", "description": "d", "owner": "o",
              "trigger": { "titleContains": ["phish"] },
              "steps": [{ "do": "revoke-sessions" }]
            }
            """);
        Assert.Contains(titleRes.Errors, e => e.Message.Contains("alertNameContains", StringComparison.Ordinal));

        // Comprehensive trigger/step/with/condition/test validation branches.
        var manySteps = string.Join(',', Enumerable.Range(1, 21).Select(_ => """{"do":"revoke-sessions"}"""));
        var res = PlaybookReader.Read($$$"""
            {
              "id": "respond-bad", "name": "n", "description": "d", "owner": "o",
              "trigger": {
                "everyIncident": true,
                "alertNameContains": ["ab"],
                "products": ["Custom Unknown SIEM"],
                "tactics": ["FakeTactic"],
                "mustHave": ["unicorn"]
              },
              "lookups": [{ "name": "BadName!", "source": "defender", "query": "DeviceEvents" }],
              "steps": [
                { "do": "unknown-action" },
                { "do": "disable-user", "approval": "automatic", "ifUnknown": "skip" },
                { "do": "revoke-sessions", "to": "usersWhoClicked", "when": { "fact": "user.riskLevel", "is": "high" } },
                { "do": "revoke-sessions", "when": { "fact": "incident.title", "contains": "x" } },
                { "do": "revoke-sessions", "when": [] },
                { "do": "revoke-sessions", "when": [
                  { },
                  { "fact": "incident.severity", "anyOf": [] },
                  { "anyOf": [], "is": "x" },
                  { "fact": "lookup.nope.rows", "is": 1 },
                  { "fact": "nonexistent.fact", "is": "x" },
                  { "fact": "incident.severity" },
                  { "fact": "incident.severity", "is": "High", "isNot": "Low" },
                  { "fact": "incident.tags", "is": "a" },
                  { "fact": "user.enabled", "contains": "true" },
                  { "fact": "incident.title", "atLeast": 1 },
                  { "fact": "user.enabled", "is": "maybe" },
                  { "fact": "incident.severity", "is": "SuperHigh" }
                ] },
                { "do": "tag-incident", "with": { "tags": ["soar-bad"] } },
                { "do": "assign-incident", "with": { "owner": "{{user.name}}" } },
                { "do": "assign-incident", "with": { "owner": "not-a-user" } },
                { "do": "revoke-sessions", "with": "not-an-object" },
                { "do": "notify-teams" },
                {{{manySteps}}}
              ],
              "tests": [
                { "name": "missing fields" }
              ]
            }
            """);

        Assert.False(res.Valid);
        Assert.Contains(res.Errors, e => e.Message.Contains("respond-", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("too short", StringComparison.Ordinal));
        Assert.Contains(res.Issues, i => i.IsWarning && i.Message.Contains("Custom Unknown SIEM", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("MITRE tactic", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("mustHave", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("everyIncident", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("lower-case letter", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("no action called", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("always needs a person", StringComparison.Ordinal));
        Assert.Contains(res.Issues, i => i.IsWarning && i.Message.Contains("does nothing without", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("usersWhoClicked", StringComparison.Ordinal));
        Assert.Contains(res.Issues, i => i.IsWarning && i.Message.Contains("renames incidents", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("list of conditions is empty", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("no lookup called", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("no fact called", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("soar-", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("Placeholders", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("At most 20 steps", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("\"incident\" is missing", StringComparison.Ordinal));
        Assert.Contains(res.Errors, e => e.Message.Contains("\"expect\" is missing", StringComparison.Ordinal));
    }
}

public class PlaybookPlannerAndRunnerHardeningTests
{
    private readonly Kit _kit = new();

    [Fact]
    public void Planner_filters_invalid_clickers_invalid_copies_loose_near_copies_and_blank_rules_or_grants()
    {
        var pb = _kit.Use("""
            {
              "id": "hardening-pb",
              "name": "Hardening PB",
              "description": "d",
              "owner": "SOC",
              "trigger": { "everyIncident": true },
              "steps": [
                { "do": "revoke-sessions", "to": "usersWhoClicked", "because": "clicked" },
                { "do": "soft-delete-email", "because": "phish" },
                { "do": "delete-inbox-rule", "because": "rule" },
                { "do": "revoke-oauth-grant", "because": "grant" }
              ]
            }
            """);

        _kit.Config.Phishing.MaxCopies = 0;
        var reportedId = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
        var looseId = "22222222-58d8-43d0-a890-08dc18c52e6d";
        var incident = Fixtures.Incident("phish-malicious") with
        {
            Accounts = [new(Kit.AliceUpn, Kit.AliceId)],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Email, SourceNames.InboxRules, SourceNames.OAuthGrants],
                Email = new EmailEnrichment
                {
                    ClicksChecked = true,
                    Copies =
                    [
                        new EmailCopy("not-a-guid", "alice@contoso.com", "a@b.com", "s", ["Phish"], "Inbox", EmailAuthResult.Unknown, null, false),
                        new EmailCopy(reportedId, "not-an-email", "a@b.com", "s", ["Phish"], "Inbox", EmailAuthResult.Unknown, null, false),
                        new EmailCopy(looseId, "bob@contoso.com", "other@b.com", "other", [], "Inbox", EmailAuthResult.Unknown, null, IsNearCopy: true) { SameSenderAndSubject = false },
                    ],
                    Clicks =
                    [
                        new UrlClick("not-a-upn", "https://evil.example", "ClickAllowed", [], DateTimeOffset.UtcNow, reportedId),
                        new UrlClick(Kit.AliceUpn, "https://evil.example", "ClickAllowed", [], DateTimeOffset.UtcNow, reportedId),
                    ],
                },
                InboxRules =
                [
                    new InboxRuleFinding(Kit.AliceId, "", "BlankRule", true, true, ["r"], "s"),
                    new InboxRuleFinding("", "rule-1", "BlankUser", true, true, ["r"], "s"),
                    new InboxRuleFinding(Kit.AliceId, "rule-ok", "RealRule", true, true, ["r"], "s"),
                ],
                OAuthGrants =
                [
                    new OAuthGrantFinding("", "app", "App", null, "sp", "res", "Principal", Kit.AliceId, Kit.AliceUpn, ["Mail.Read"], ["Mail.Read"]),
                    new OAuthGrantFinding("grant-1234567890", "app", "App", null, "sp", "res", "Principal", "not-a-guid", Kit.AliceUpn, ["Mail.Read"], ["Mail.Read"]),
                    new OAuthGrantFinding("grant-ok-1234567", "app", "App", null, "sp", "res", "Principal", Kit.AliceId, Kit.AliceUpn, ["Mail.Read"], ["Mail.Read"]),
                ],
            },
        };

        var plan = _kit.Planner.Plan(pb, incident, new PlanOptions());

        Assert.Equal([Kit.AliceUpn], plan.Steps.Where(s => s.ActionName == ActionNames.RevokeSessions).Select(s => s.TargetId));
        Assert.DoesNotContain(plan.Steps, s => s.TargetId == "not-a-guid");
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.SoftDeleteEmail && s.TargetId == looseId && s.Mode == ActionMode.RequiresApproval);
        Assert.Single(plan.Steps, s => s.ActionName == ActionNames.DeleteInboxRule);
        Assert.Single(plan.Steps, s => s.ActionName == ActionNames.RevokeOAuthGrant);
    }

    [Fact]
    public async Task Lookup_runner_covers_defender_sentinel_dates_surrogate_truncation_hidden_and_errors()
    {
        var runner = new PlaybookLookupRunner(_kit.Hunting, _kit.SentinelLogs, NullLogger<PlaybookLookupRunner>.Instance);
        var longWithEmoji = new string('a', 198) + "😀tail";
        _kit.Hunting.Respond = _ =>
        [
            new JsonObject
            {
                ["When"] = JsonValue.Create(new DateTimeOffset(2026, 11, 17, 12, 30, 0, TimeSpan.Zero)),
                ["Big"] = longWithEmoji,
                ["Obj"] = new JsonArray("x"),
            },
        ];
        _kit.SentinelLogs.Throw = new HttpRequestException("LA down");

        var lookups = new List<PlaybookLookup>
        {
            new("def", LookupSource.Defender, "DeviceEvents", TimeSpan.FromHours(1), Show: true),
            new("hidden", LookupSource.Defender, "DeviceEvents", TimeSpan.FromHours(1), Show: false),
            new("sent", LookupSource.Sentinel, "SecurityEvent", TimeSpan.FromHours(1), Show: true),
        };

        var enriched = await runner.RunAsync(Fixtures.Incident("identity-high"), lookups, default);

        var def = Assert.Single(enriched.Enrichment!.Lookups, l => l.Name == "def");
        Assert.Equal("2026-11-17 12:30", def.First["When"]);
        Assert.False(char.IsHighSurrogate(def.First["Big"][^2]));
        Assert.EndsWith("…", def.First["Big"], StringComparison.Ordinal);
        Assert.Single(def.Samples);

        var hidden = Assert.Single(enriched.Enrichment.Lookups, l => l.Name == "hidden");
        Assert.Empty(hidden.Samples);
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("Lookup sent failed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Json_playbook_service_handles_disabled_playbook_limiter_error_blank_commit_and_kit_audit_alerts()
    {
        var pb = _kit.Use("""
            {
              "id": "svc-pb",
              "name": "Service PB",
              "description": "d",
              "owner": "SOC",
              "trigger": { "everyIncident": true },
              "steps": [{ "do": "revoke-sessions" }]
            }
            """);

        // All alerts raised by kit -> MatchAsync skips.
        var kitOnly = Fixtures.Incident("identity-high") with
        {
            Alerts = [new IncidentAlert("a1", "SOAR: automated action failed", ProductName: "Microsoft Sentinel")],
        };
        Assert.Empty(await _kit.JsonPlaybooks.MatchAsync(kitOnly, default));

        // Mixed real + kit alert -> MatchAsync strips kit alert and matches real alert.
        var mixed = Fixtures.Incident("identity-high") with
        {
            Alerts =
            [
                new IncidentAlert("a1", "SOAR: automated action failed", ProductName: "Microsoft Sentinel"),
                new IncidentAlert("a2", "Real attack", ProductName: "Microsoft Entra ID Protection") { Severity = IncidentSeverity.High },
            ],
        };
        var matched = Assert.Single(await _kit.JsonPlaybooks.MatchAsync(mixed, default));
        Assert.Equal(["a2"], matched.Alerts.Select(a => a.Id));

        // Playbook removed from bundle -> PlanAsync returns explanatory note.
        var missing = await _kit.JsonPlaybooks.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "gone-pb", "c"), default);
        Assert.Empty(missing.Plan.Steps);
        Assert.Contains(missing.Plan.Notes, n => n.Contains("no longer switched on", StringComparison.Ordinal));

        // Limiter failure -> OverLimit=true (approval required), blank commit -> "unknown".
        var failingLimiter = Substitute.For<IRunLimiter>();
        failingLimiter.CountAsync(Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("table down"));
        var source = new StaticPlaybookSource(new PlaybookSet("  ", [new ActivePlaybook(pb, SoarMode.Enforce)], []));
        var svc = new JsonPlaybookService(source, _kit.Enrichment,
            new PlaybookLookupRunner(_kit.Hunting, _kit.SentinelLogs, NullLogger<PlaybookLookupRunner>.Instance),
            _kit.Planner, failingLimiter, _kit.Options, _kit.Time, NullLogger<JsonPlaybookService>.Instance);

        var planned = await svc.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), pb.Id, "c"), default);
        Assert.Equal(ActionMode.RequiresApproval, Assert.Single(planned.Plan.Steps).Mode);
        Assert.Contains(planned.Plan.Notes, n => n.Contains("Git commit unknown", StringComparison.Ordinal));
    }
}

public class ActionHardeningAndCoverageTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Restrict_app_execution_and_device_rollbacks_validate_targets_and_handle_comments()
    {
        var restrict = _kit.Actions.Find(ActionNames.RestrictAppExecution);
        Assert.Equal(TargetKind.Device, restrict.TargetKind);

        var exec = await restrict.ExecuteAsync(new ActionRequest("", Kit.Workstation, "r", Kit.ApproverUpn, "c1", "pb"), default);
        Assert.Equal(ActionStatus.Succeeded, exec.Status);
        Assert.Contains($"restrict:{Kit.Workstation}", _kit.Defender.Calls);

        var rollbackOk = await restrict.RollbackAsync(new ActionRecord(Kit.IncidentArmId, ActionNames.RestrictAppExecution, Kit.Workstation, exec.ExternalId, "c1"), default, Kit.ApproverUpn);
        Assert.Equal(ActionStatus.Succeeded, rollbackOk.Status);
        Assert.Contains($"unrestrict:{Kit.Workstation}", _kit.Defender.Calls);

        var rollbackBad = await restrict.RollbackAsync(new ActionRecord(Kit.IncidentArmId, ActionNames.RestrictAppExecution, "not-a-machine", null, "c1"), default, Kit.ApproverUpn);
        Assert.Equal(GuardCodes.InvalidTarget, rollbackBad.ErrorCode);

        var isolate = _kit.Actions.Find(ActionNames.IsolateDevice);
        var isoBad = await isolate.RollbackAsync(new ActionRecord(Kit.IncidentArmId, ActionNames.IsolateDevice, "bad-id", null, "c1"), default, Kit.ApproverUpn);
        Assert.Equal(GuardCodes.InvalidTarget, isoBad.ErrorCode);

        var isoSel = await isolate.ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn,
            new Dictionary<string, string> { [IsolateDeviceAction.IsolationTypeParameter] = "Selective" }), default);
        Assert.Equal(ActionStatus.Succeeded, isoSel.Status);
        Assert.Contains($"isolate:Selective:{Kit.Workstation}", _kit.Defender.Calls);
    }

    [Fact]
    public async Task User_indicator_and_email_rollbacks_validate_recorded_targets_and_ids()
    {
        var disable = _kit.Actions.Find(ActionNames.DisableUser);
        Assert.Equal(GuardCodes.InvalidTarget, (await disable.RollbackAsync(new(Kit.IncidentArmId, ActionNames.DisableUser, "bad", null, "c"), default)).ErrorCode);

        var forcePwd = _kit.Actions.Find(ActionNames.ForcePasswordChange);
        Assert.Equal(GuardCodes.InvalidTarget, (await forcePwd.RollbackAsync(new(Kit.IncidentArmId, ActionNames.ForcePasswordChange, "bad", null, "c"), default)).ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, (await forcePwd.RollbackAsync(new(Kit.IncidentArmId, ActionNames.ForcePasswordChange, Kit.AliceId, null, "c"), default)).Status);

        var confirm = _kit.Actions.Find(ActionNames.ConfirmCompromised);
        Assert.Equal(GuardCodes.InvalidTarget, (await confirm.RollbackAsync(new(Kit.IncidentArmId, ActionNames.ConfirmCompromised, "bad", "not-a-guid", "c"), default)).ErrorCode);
        Assert.Equal(GuardCodes.NotFound, (await confirm.RollbackAsync(new(Kit.IncidentArmId, ActionNames.ConfirmCompromised, "nobody@contoso.com", "not-a-guid", "c"), default)).ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, (await confirm.RollbackAsync(new(Kit.IncidentArmId, ActionNames.ConfirmCompromised, Kit.AliceUpn, null, "c"), default)).Status);

        var block = _kit.Actions.Find(ActionNames.BlockIndicator);
        Assert.Equal(GuardCodes.NotFound, (await block.RollbackAsync(new(Kit.IncidentArmId, ActionNames.BlockIndicator, "1.2.3.4", "   ", "c"), default)).ErrorCode);

        var email = _kit.Actions.Find(ActionNames.SoftDeleteEmail);
        Assert.Equal(TargetKind.Email, email.TargetKind);
        Assert.Equal(GuardCodes.InvalidTarget, (await email.RollbackAsync(new(Kit.IncidentArmId, ActionNames.SoftDeleteEmail, "not-guid", null, "c"), default)).ErrorCode);
        Assert.Equal(GuardCodes.InvalidTarget, (await email.RollbackAsync(new(Kit.IncidentArmId, ActionNames.SoftDeleteEmail, "73ca4154-58d8-43d0-a890-08dc18c52e6d", null, "c",
            new Dictionary<string, string> { [SoftDeleteEmailAction.RecipientsParameter] = "bad-email" }), default)).ErrorCode);
    }

    [Fact]
    public async Task Incident_actions_handle_surrogate_truncation_strict_enums_and_malformed_notes()
    {
        var taskAction = _kit.Actions.Find(ActionNames.AddIncidentTask);
        var titleWithEmojiAtBoundary = new string('a', AddIncidentTaskAction.MaxTitle - 1) + "😀rest";
        var taskResult = await taskAction.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string>
        {
            [AddIncidentTaskAction.TitleParameter] = titleWithEmojiAtBoundary,
            [AddIncidentTaskAction.DescriptionParameter] = "desc",
        }), default);
        Assert.Equal(ActionStatus.Succeeded, taskResult.Status);
        var addedTitle = Assert.Single(_kit.Incidents.Tasks).Title;
        Assert.Equal(AddIncidentTaskAction.MaxTitle - 1, addedTitle.Length);
        Assert.False(char.IsHighSurrogate(addedTitle[^1]));

        var sevAction = _kit.Actions.Find(ActionNames.SetIncidentSeverity);
        Assert.Equal(GuardCodes.InvalidTarget, (await sevAction.CheckGuardsAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [SetIncidentSeverityAction.SeverityParameter] = " 1" }), default)).Code);

        var closeAction = _kit.Actions.Find(ActionNames.CloseIncident);
        Assert.Equal(GuardCodes.InvalidTarget, (await closeAction.CheckGuardsAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [CloseIncidentAction.ClassificationParameter] = "1" }), default)).Code);

        var notify = _kit.Actions.Find(ActionNames.NotifyTeams);
        Assert.Equal(GuardCodes.InvalidTarget, (await notify.CheckGuardsAsync(new ActionRequest(Kit.IncidentArmId, Kit.IncidentArmId, "r", null, "c", "p",
            new Dictionary<string, string> { [NotifyTeamsAction.KindParameter] = " 0" }, Fixtures.Incident("identity-high")), default)).Code);

        // Malformed / deeply nested notes decode cleanly to empty without throwing.
        var deep = new string('[', 32) + new string(']', 32);
        var notifyOk = await notify.ExecuteAsync(new ActionRequest(Kit.IncidentArmId, Kit.IncidentArmId, "r", null, "c", "p",
            new Dictionary<string, string> { [NotifyTeamsAction.KindParameter] = nameof(NotifyKind.Severity), [NotifyTeamsAction.NotesParameter] = deep },
            Fixtures.Incident("identity-high")), default);
        Assert.Equal(ActionStatus.Succeeded, notifyOk.Status);
    }

    [Fact]
    public async Task Response_action_pipeline_covers_timeout_hint_store_failures_rollback_modes_and_catalog_find()
    {
        Assert.Throws<KeyNotFoundException>(() => _kit.Actions.Find("does-not-exist"));

        // Non-undoable action default rollback returns Skipped.
        var revoke = _kit.Actions.Find(ActionNames.RevokeSessions);
        var noUndo = await revoke.RollbackAsync(new(Kit.IncidentArmId, ActionNames.RevokeSessions, Kit.AliceId, null, "c"), default);
        Assert.Equal(ActionStatus.Skipped, noUndo.Status);

        // Rollback in Off and DryRun modes.
        var disable = _kit.Actions.Find(ActionNames.DisableUser);
        _kit.Config.Mode = SoarMode.Off;
        Assert.Equal(ActionStatus.Disabled, (await disable.RollbackAsync(new(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c"), default)).Status);
        _kit.Config.Mode = SoarMode.DryRun;
        Assert.Equal(ActionStatus.DryRun, (await disable.RollbackAsync(new(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c"), default)).Status);
        _kit.Config.Mode = SoarMode.Enforce;

        // Rollback exception returns Failed while the account is still disabled.
        _kit.Directory.AddUser(Kit.AliceId, Kit.AliceUpn, enabled: false);
        _kit.Identity.ThrowOnCall = new InvalidOperationException("Graph 500");
        Assert.Equal(ActionStatus.Failed, (await disable.RollbackAsync(new(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c"), default)).Status);

        _kit.Directory.AddUser(Kit.AliceId, Kit.AliceUpn);

        // ExecuteCoreAsync timeout exception includes timeout hint.
        _kit.Identity.ThrowOnCall = new TimeoutException("gateway timeout");
        var timedOut = await revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        Assert.Equal(ActionStatus.Failed, timedOut.Status);
        Assert.Contains("timed out and may still have been processed", timedOut.Message, StringComparison.Ordinal);
        _kit.Identity.ThrowOnCall = null;

        // Store failures (SetAsync, ReleaseAsync, History.AddAsync, History.RemoveAsync, Audit.WriteAsync) are absorbed without hiding action result.
        var badIdem = Substitute.For<IIdempotencyStore>();
        badIdem.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((DoneAction?)null);
        badIdem.TryClaimAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(true);
        badIdem.SetAsync(Arg.Any<string>(), Arg.Any<DoneAction>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("set fail"));
        badIdem.ReleaseAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("release fail"));
        badIdem.RemoveAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("remove fail"));

        var badHistory = Substitute.For<IActionHistory>();
        badHistory.AddAsync(Arg.Any<ActionRecord>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("add fail"));
        badHistory.RemoveAsync(Arg.Any<ActionRecord>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("rm fail"));

        var badAudit = Substitute.For<IAuditSink>();
        badAudit.WriteAsync(Arg.Any<AuditRecord>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("audit fail"));

        var badServices = new ActionServices(_kit.Options, badIdem, badAudit, _kit.Time, new BuildInfo("sha"), NullLoggerFactory.Instance, badHistory);
        var resilient = new DisableUserAction(badServices, _kit.IdentityGuard, _kit.Identity, _kit.Directory);
        var ok = await resilient.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.Equal(ActionStatus.Succeeded, ok.Status);

        var rb = await resilient.RollbackAsync(new(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c", Key: "k1"), default, Kit.ApproverUpn);
        Assert.Equal(ActionStatus.Succeeded, rb.Status);

        // Idempotency GetAsync throwing on first lookup fails closed with idempotency-error.
        badIdem.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("store down"));
        var getErr = await resilient.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.Equal("idempotency-error", getErr.ErrorCode);

        // TryClaimAsync throwing fails closed with idempotency-error.
        badIdem.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((DoneAction?)null);
        badIdem.TryClaimAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("claim fail"));
        var claimErr = await resilient.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.Equal("idempotency-error", claimErr.ErrorCode);

        // Guard throwing outside ExecuteCoreAsync is caught by ExecuteAsync and audited as pipeline error.
        var throwingAction = new ThrowingGuardAction(_kit.Services);
        var pipeErr = await throwingAction.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        Assert.Equal(ActionStatus.Failed, pipeErr.Status);
        Assert.Equal(nameof(InvalidOperationException), pipeErr.ErrorCode);

        // Second GetAsync (inside claim) returning an already-done result returns Duplicate; throwing returns idempotency-error.
        var raceIdem = Substitute.For<IIdempotencyStore>();
        raceIdem.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns((DoneAction?)null, new DoneAction(ActionResult.Succeeded("first"), _kit.Time.GetUtcNow()));
        raceIdem.TryClaimAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(true);
        var raceSvc = new ActionServices(_kit.Options, raceIdem, _kit.Audit, _kit.Time, new BuildInfo("sha"), NullLoggerFactory.Instance, _kit.History);
        var raceAction = new RevokeSessionsAction(raceSvc, _kit.IdentityGuard, _kit.Identity);
        Assert.Equal(ActionStatus.Duplicate, (await raceAction.ExecuteAsync(Kit.Request(Kit.AliceId), default)).Status);

        var secondThrowIdem = Substitute.For<IIdempotencyStore>();
        var calls = 0;
        secondThrowIdem.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(_ => ++calls == 1 ? Task.FromResult<DoneAction?>(null) : Task.FromException<DoneAction?>(new InvalidOperationException("second fail")));
        secondThrowIdem.TryClaimAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(true);
        var secondThrowSvc = new ActionServices(_kit.Options, secondThrowIdem, _kit.Audit, _kit.Time, new BuildInfo("sha"), NullLoggerFactory.Instance, _kit.History);
        Assert.Equal("idempotency-error", (await new RevokeSessionsAction(secondThrowSvc, _kit.IdentityGuard, _kit.Identity).ExecuteAsync(Kit.Request(Kit.AliceId), default)).ErrorCode);
    }

    [Fact]
    public async Task Quarantine_oauth_inbox_rule_and_incident_update_actions_cover_guard_and_skip_branches()
    {
        var quarantine = _kit.Actions.Find(ActionNames.QuarantineFile);
        Assert.Equal(GuardCodes.InvalidTarget, (await quarantine.CheckGuardsAsync(Kit.Request(Kit.Workstation), default)).Code);
        _kit.Config.Allowlist.FileHashes.Add("66ff8abe7238aa19d0c718e03096f23efc6dce95");
        Assert.Equal(GuardCodes.Allowlisted, (await quarantine.CheckGuardsAsync(Kit.Request(Kit.Workstation, parameters: new Dictionary<string, string> { [QuarantineFileAction.Sha1Parameter] = "66ff8abe7238aa19d0c718e03096f23efc6dce95" }), default)).Code);

        var oauth = _kit.Actions.Find(ActionNames.RevokeOAuthGrant);
        Assert.Equal(GuardCodes.InvalidTarget, (await oauth.CheckGuardsAsync(Kit.Request("short"), default)).Code);
        Assert.Equal(GuardCodes.InvalidTarget, (await oauth.CheckGuardsAsync(Kit.Request("valid-grant-id-123456"), default)).Code);
        Assert.Equal(GuardCodes.NotFound, (await oauth.RollbackAsync(new(Kit.IncidentArmId, ActionNames.RevokeOAuthGrant, "valid-grant-id-123456", null, "c"), default)).ErrorCode);

        var delRule = _kit.Actions.Find(ActionNames.DeleteInboxRule);
        Assert.Equal(GuardCodes.InvalidTarget, (await delRule.CheckGuardsAsync(Kit.Request(Kit.AliceId), default)).Code);
        Assert.Equal(GuardCodes.NotFound, (await delRule.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, new Dictionary<string, string> { [Soar.Core.Actions.Mailbox.DeleteInboxRuleAction.RuleIdParameter] = "missingRule1" }), default)).ErrorCode);

        var assign = _kit.Actions.Find(ActionNames.AssignIncident);
        Assert.Equal(GuardCodes.NotFound, (await assign.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [AssignIncidentAction.OwnerParameter] = "nobody@contoso.com" }), default)).ErrorCode);
        _kit.Incidents.Owner = new DirectoryUser(Kit.AliceId, Kit.AliceUpn, true);
        Assert.Equal(GuardCodes.AlreadyOwned, (await assign.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [AssignIncidentAction.OwnerParameter] = Kit.BobUpn }), default)).ErrorCode);

        var close = _kit.Actions.Find(ActionNames.CloseIncident);
        Assert.Equal(GuardCodes.IncidentChanged, (await close.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [CloseIncidentAction.ClassificationParameter] = nameof(IncidentClassification.FalsePositive) }), default)).ErrorCode);

        var notify = _kit.Actions.Find(ActionNames.NotifyTeams);
        Assert.Equal(GuardCodes.InvalidTarget, (await notify.CheckGuardsAsync(new ActionRequest(Kit.IncidentArmId, Kit.IncidentArmId, "r", null, "c", "p",
            new Dictionary<string, string> { [NotifyTeamsAction.KindParameter] = nameof(NotifyKind.Severity), [NotifyTeamsAction.EmailToParameter] = "bad" },
            Fixtures.Incident("identity-high")), default)).Code);
    }

    private sealed class ThrowingGuardAction(ActionServices services) : ResponseActionBase(services)
    {
        public override string Name => "throwing-guard";
        public override ActionMode DefaultMode => ActionMode.Auto;
        public override TargetKind TargetKind => TargetKind.User;
        public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
            throw new InvalidOperationException("guard exploded");
        protected override Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct) =>
            Task.FromResult(ActionResult.Succeeded("never"));
    }
}

public class WorkflowAndReportsHardeningTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Weekly_report_handles_disabled_email_recipients_negative_values_overflow_and_deep_json()
    {
        _kit.Config.Mode = SoarMode.Off;
        Assert.Null(await _kit.Reports.RunAsync(default));

        _kit.Config.Mode = SoarMode.Enforce;
        _kit.Config.QuickWins[QuickWins.WeeklyReport] = false;
        Assert.Null(await _kit.Reports.RunAsync(default));

        _kit.Config.QuickWins[QuickWins.WeeklyReport] = true;
        _kit.Config.Report.EmailTo = ["soc@contoso.com", "SOC@contoso.com", "not-an-email", null!];
        _kit.SentinelLogs.Respond = q => q.Contains("SoarAudit_CL", StringComparison.Ordinal) && !q.Contains("SecurityIncident", StringComparison.Ordinal)
            ? [new JsonObject { ["Actions"] = -5, ["Approved"] = 1e20, ["DryRunActions"] = new string('[', 30) + new string(']', 30) }]
            : [new JsonObject { ["Incidents"] = 2, ["MeanMinutesToContain"] = -3.5 }];

        var report = await _kit.Reports.RunAsync(default);
        Assert.NotNull(report);
        Assert.Equal(0, report!.ActionsTaken);
        Assert.Equal(0, report.Approved);
        Assert.Null(report.MeanMinutesToContain);
        Assert.Empty(report.ActionsStillInDryRun);

        var posted = Assert.Single(_kit.Notifications.Posted);
        Assert.NotNull(posted.Email);
        Assert.Equal(["soc@contoso.com"], posted.Email!.To);
        Assert.Equal("SOAR weekly report 2026-11-17", posted.Email.Subject);
    }

    [Fact]
    public async Task Alert_entity_scope_ignores_unrelated_rows_handles_null_host_and_enforces_cap()
    {
        var scope = new AlertEntityScope(_kit.SentinelLogs, NullLogger<AlertEntityScope>.Instance);
        var incident = Fixtures.Incident("identity-high") with
        {
            Alerts =
            [
                new IncidentAlert("a1", "Alert 1", ProductName: "Microsoft Entra ID Protection") { Severity = IncidentSeverity.High },
                new IncidentAlert("a2", "Alert 2", ProductName: "Microsoft Defender for Endpoint") { Severity = IncidentSeverity.Low },
            ],
            Hosts = [new HostEntity(null, null), new HostEntity(Kit.Workstation, "ws-1.contoso.com")],
        };

        // Extra unrelated alert row should not pollute entities or yield negative missing count.
        _kit.SentinelLogs.Respond = _ =>
        [
            new JsonObject { ["SystemAlertId"] = "unrelated", ["Entities"] = $"[\"{Kit.Workstation}\"]" },
            new JsonObject { ["SystemAlertId"] = "a1", ["Entities"] = $"[\"{Kit.AliceId}\"]" },
        ];
        var narrowed = await scope.NarrowAsync(incident, ["a1"], unsure: false, default);
        Assert.True(narrowed.Focus!.EntitiesKnown);
        Assert.Empty(narrowed.Hosts);
        Assert.Single(narrowed.Accounts);

        // Missing alert row -> EntitiesKnown stays false.
        _kit.SentinelLogs.Respond = _ => [new JsonObject { ["SystemAlertId"] = "unrelated", ["Entities"] = "[]" }];
        var missing = await scope.NarrowAsync(incident, ["a1"], unsure: false, default);
        Assert.False(missing.Focus!.EntitiesKnown);

        // Malformed JSON -> EntitiesKnown stays false.
        _kit.SentinelLogs.Respond = _ => [new JsonObject { ["SystemAlertId"] = "a1", ["Entities"] = "{bad json" }];
        Assert.False((await scope.NarrowAsync(incident, ["a1"], unsure: false, default)).Focus!.EntitiesKnown);

        // Over 10,000 unique entity values -> fails closed (EntitiesKnown false).
        var hugeArray = "[" + string.Join(',', Enumerable.Range(0, 10_005).Select(i => $"\"v{i}\"")) + "]";
        _kit.SentinelLogs.Respond = _ => [new JsonObject { ["SystemAlertId"] = "a1", ["Entities"] = hugeArray }];
        Assert.False((await scope.NarrowAsync(incident, ["a1"], unsure: false, default)).Focus!.EntitiesKnown);
    }

    [Fact]
    public async Task Undo_planner_skips_ledger_when_no_alerts_and_deduplicates_merged_records()
    {
        var ledger = Substitute.For<IAlertLedger>();
        var planner = new UndoPlanner(_kit.History, _kit.Actions, ledger, _kit.SentinelLogs, _kit.Directory, NullLogger<UndoPlanner>.Instance);

        var noAlerts = Fixtures.Incident("identity-high") with { Alerts = [] };
        var emptyPlan = await planner.PlanAsync(noAlerts, default);
        Assert.Empty(emptyPlan.Steps);
        await ledger.DidNotReceiveWithAnyArgs().FindAsync(default!, default);

        // Record same key on current incident and merged incident -> planned once only.
        var rec = new ActionRecord(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "corr-1", Key: "same-key", At: null);
        await _kit.History.AddAsync(rec, default);
        var otherArmId = Kit.IncidentArmId[..^1] + "9";
        var mergedRec = rec with { IncidentArmId = otherArmId, Key = "same-key" };
        var dupHistory = Substitute.For<IActionHistory>();
        dupHistory.ListAsync(Kit.IncidentArmId, Arg.Any<CancellationToken>()).Returns([rec]);
        dupHistory.ListAsync(otherArmId, Arg.Any<CancellationToken>()).Returns([mergedRec]);
        ledger.FindAsync(Arg.Any<IReadOnlyCollection<string>>(), Arg.Any<CancellationToken>())
            .Returns([new HandledAlert("a1", PlaybookTypes.RespondUser, otherArmId, "inst", "corr-1")]);

        var withAlert = Fixtures.Incident("identity-high") with { Alerts = [new("a1", "Alert")] };
        var plan = await new UndoPlanner(dupHistory, _kit.Actions, ledger, _kit.SentinelLogs, _kit.Directory, NullLogger<UndoPlanner>.Instance).PlanAsync(withAlert, default);
        var step = Assert.Single(plan.Steps);
        Assert.Contains("Done earlier", step.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Plan_rules_and_workflow_instance_id_handle_edge_cases()
    {
        var incident = Fixtures.Incident("identity-high");
        var plan = new ResponsePlan(PlaybookTypes.Notify,
            [new(ActionNames.CloseIncident, TargetKind.Incident, incident.IncidentArmId, ActionMode.Auto, "close"),
             new(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "revoke")],
            [])
        { Labels = [IncidentLabels.Clean, "keep-me"] };

        Assert.Same(plan, PlanRules.ForFocus(plan, null, false, incident, new FanOutOptions()));

        var leftOut = Enumerable.Range(1, 12).Select(i => $"entity-{i}").ToList();
        var focus = new AlertFocus([], 3, EntitiesKnown: false, leftOut);
        var updated = PlanRules.ForFocus(plan, focus, followUp: true, incident, new FanOutOptions { MaxUsers = -5 });

        Assert.DoesNotContain(updated.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Equal(ActionMode.RequiresApproval, Assert.Single(updated.Steps).Mode);
        Assert.Equal(["keep-me"], updated.Labels);
        Assert.Contains(updated.Notes, n => n.Contains("listed none", StringComparison.Ordinal));
        Assert.Contains(updated.Notes, n => n.Contains("and 2 more", StringComparison.Ordinal));

        // Duplicate alert IDs produce the same orchestration InstanceId.
        var a = IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId, PlaybookTypes.RespondUser, ["a1", "A1"]);
        var b = IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId, PlaybookTypes.RespondUser, ["a1"]);
        Assert.Equal(a, b);
    }

    [Fact]
    public async Task Workflow_services_handles_unknown_action_unapproved_undo_and_transient_errors()
    {
        var input = new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c1");
        var unknown = await _kit.Workflow.RunStepAsync(new RunStepInput(input, new(ActionNames.RevokeSessions + "-nope", TargetKind.User, Kit.AliceId, ActionMode.Auto, "r"), null), default);
        Assert.Equal("unknown-action", unknown.ErrorCode);

        var undoRecord = new ActionRecord(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c1");
        var undoStep = new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "undo", Undo: undoRecord);
        var unapprovedUndo = await _kit.Workflow.RunStepAsync(new RunStepInput(input, undoStep, ApprovedBy: null), default);
        Assert.Equal(GuardCodes.ApprovalRequired, unapprovedUndo.ErrorCode);

        // RequestApprovalAsync throwing clears leases and rethrows; WriteBackAsync absorbs label failure; AuditNotRunAsync absorbs audit failure.
        var badApprovals = Substitute.For<IApprovalRequester>();
        badApprovals.RequestAsync(Arg.Any<ApprovalRequest>(), Arg.Any<JsonObject>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new HttpRequestException("Teams down"));
        var badLedger = Substitute.For<IAlertLedger>();
        badLedger.ClearAskedAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("clear fail"));
        var badAudit = Substitute.For<IAuditSink>();
        badAudit.WriteAsync(Arg.Any<AuditRecord>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("audit fail"));
        var badIncidents = new FakeIncidentWriter { ThrowOnLabels = new InvalidOperationException("label fail") };

        var wf = new WorkflowServices(_kit.Decisions, _kit.Actions, _kit.Enrichment, badIncidents, badApprovals, _kit.Options,
            badAudit, _kit.Time, _kit.Services.Build, _kit.JsonPlaybooks, new UndoPlanner(_kit.History, _kit.Actions, badLedger, _kit.SentinelLogs, _kit.Directory, NullLogger<UndoPlanner>.Instance),
            new AlertEntityScope(_kit.SentinelLogs, NullLogger<AlertEntityScope>.Instance),
            new PilotScope(_kit.Directory, _kit.Defender, _kit.Options, NullLogger<PilotScope>.Instance),
            _kit.Idempotency, badLedger, NullLogger<WorkflowServices>.Instance);

        var step = new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r");
        await Assert.ThrowsAsync<HttpRequestException>(() => wf.RequestApprovalAsync(
            new ApprovalRequest("inst", Kit.IncidentArmId, "T", IncidentSeverity.High, [step], [], TimeSpan.FromMinutes(30), "c1"), default));

        var wb = new WriteBackInput(input, new ResponsePlan(PlaybookTypes.RespondUser, [step], []), SoarMode.Enforce,
            [new StepOutcome(step, ActionResult.Skipped("denied", GuardCodes.Denied), NotRun: true)]);
        await wf.AuditNotRunAsync(wb, default);
        await wf.WriteBackAsync(wb, default);
        Assert.Single(badIncidents.Comments);
    }

    [Fact]
    public void Queries_kql_model_helpers_and_service_collection_registration_are_covered()
    {
        Assert.Throws<ArgumentException>(() => HuntingQueries.SignIns("bad table!", ["a@b.com"], TimeSpan.FromHours(1)));
        Assert.Throws<ArgumentNullException>(() => HuntingQueries.SignIns("SigninLogs", null!, TimeSpan.FromHours(1)));
        var emailQ = HuntingQueries.EmailCopies(["id1"], [(null!, null!)], [], [], TimeSpan.Zero, maxRows: 0);
        Assert.Contains("| take 1", emailQ, StringComparison.Ordinal);
        Assert.Contains("ago(1m)", emailQ, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => Kql.Let("1bad", "x"));
        Assert.Equal("datetime(2026-11-17T01:00:00.000Z)", Kql.DateTime(new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero)));
        Assert.Equal("1m", Kql.Minutes(TimeSpan.FromSeconds(-5)));

        Assert.False(PlaybookTypes.IsReserved(null));
        Assert.Equal("IsolateDevice", ActionNames.ToConfigKey(ActionNames.IsolateDevice));
        Assert.False(KitAuditRules.Raised(new IncidentAlert("a1", "")));
        Assert.True(ModePolicy.RequiresApprover(SoarMode.Enforce, (ActionMode)99));
        Assert.Equal(StepExecution.Skip, ModePolicy.Resolve((SoarMode)99, ActionMode.Auto));

        var services = new TestServiceCollection();
        services.AddSoarCore();
        Assert.Equal(ActionNames.All.Count, services.Count(d => d.ServiceType == typeof(IResponseAction)));
        Assert.Equal(
            typeof(IEnrichmentSource).Assembly.GetTypes().Where(t => t.IsClass && !t.IsAbstract && t.IsAssignableTo(typeof(IEnrichmentSource))).Select(t => t.Name).Order(StringComparer.Ordinal),
            services.Where(d => d.ServiceType == typeof(IEnrichmentSource)).Select(d => d.ImplementationType!.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Playbook_text_trigger_alert_routing_and_in_memory_stores_cover_edge_branches()
    {
        // PlaybookText edge branches: max <= 1, surrogate cut, >5 values, empty scope.
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [.. Enumerable.Range(1, 7).Select(i => new AccountEntity($"u{i}@contoso.com", null))],
        };
        var ctx = new FactContext(incident, _kit.Config);
        Assert.Equal("", PlaybookText.Render("hello", ctx, 0));
        Assert.Equal("…", PlaybookText.Render("hello", ctx, 1));
        var cut = PlaybookText.Render("abc😀def", ctx, 5);
        Assert.False(char.IsHighSurrogate(cut[^2]));
        Assert.Contains("and 2 more", PlaybookText.Render("{{user.name}}", ctx, 200), StringComparison.Ordinal);
        Assert.Equal("unknown", PlaybookText.Render("{{device.name}}", ctx, 50));

        // PlaybookTrigger edge branches: 0 alerts, unsure multi-product/tactic, app entity, unknown entity.
        var noAlertInc = incident with { Alerts = [], Title = "Phish alert", ProductNames = ["Microsoft Sentinel"], Tactics = ["InitialAccess"], Applications = [new("11111111-1111-1111-1111-111111111111", "App")] };
        var trig = new PlaybookTrigger { AlertNameContains = ["phish"], Products = ["Azure Sentinel"], Tactics = ["InitialAccess"], MustHave = ["app"] };
        Assert.True(trig.Matches(noAlertInc));
        Assert.False((trig with { MustHave = ["unknown-entity"] }).Matches(noAlertInc));

        var multiNoProd = incident with
        {
            Alerts = [new("a1", "A"), new("a2", "B")],
            ProductNames = ["Microsoft Defender for Endpoint", "Microsoft Sentinel"],
        };
        var unsureTrigger = new PlaybookTrigger { Products = ["Microsoft Defender for Endpoint"] };
        Assert.True(unsureTrigger.Match(multiNoProd).Unsure);

        // AlertRouting edge branches: unlisted alerts and unsure multi-alert.
        var unlisted = incident with { Alerts = [], AlertCount = 2 };
        Assert.Single(AlertRouting.Plan(unlisted, PlaybookTypes.RespondUser, [], []));
        Assert.Single(AlertRouting.Plan(unlisted, PlaybookTypes.Notify, [], []));
        Assert.True(AlertRouting.ForBuiltIn(PlaybookTypes.RespondUser, multiNoProd).Unsure);

        // InMemory stores: ledger Add/Find/Lease expiry, history Count/Remove, idempotency Claim/Release/Remove.
        var ledger = new InMemoryAlertLedger();
        var now = _kit.Time.GetUtcNow();
        await ledger.AddAsync([new HandledAlert("a1", PlaybookTypes.RespondUser, Kit.IncidentArmId, "inst", "c1")], default);
        Assert.Single(await ledger.FindAsync(["A1"], default));
        Assert.Null(await ledger.TryAskAsync("k1", new Lease("owner1", now.AddMinutes(5)), now, default));
        Assert.NotNull(await ledger.TryAskAsync("k1", new Lease("owner2", now.AddMinutes(5)), now.AddMinutes(1), default));
        Assert.Null(await ledger.TryAskAsync("k1", new Lease("owner2", now.AddMinutes(10)), now.AddMinutes(6), default));
        await ledger.SetAskedAsync("k1", new Lease("owner2", now.AddMinutes(20)), default);
        await ledger.ClearAskedAsync("k1", "owner2", default);
        Assert.Null(await ledger.TryAskAsync("k1", new Lease("owner3", now.AddMinutes(25)), now.AddMinutes(7), default));

        var history = new InMemoryActionHistory();
        Assert.Equal(1, await history.CountAsync("pb", now, default));
        Assert.Equal(2, await history.CountAsync("pb", now, default));
        var hrec = new ActionRecord(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c1");
        await history.AddAsync(hrec, default);
        await history.RemoveAsync(hrec, default);
        Assert.Empty(await history.ListAsync(Kit.IncidentArmId, default));

        var idem = new InMemoryIdempotencyStore();
        Assert.True(await idem.TryClaimAsync("k", "o1", now, now.AddMinutes(5), default));
        Assert.True(await idem.TryClaimAsync("k", "o1", now, now.AddMinutes(5), default));
        Assert.False(await idem.TryClaimAsync("k", "o2", now, now.AddMinutes(5), default));
        await idem.ReleaseAsync("k", "o1", default);
        Assert.True(await idem.TryClaimAsync("k", "o2", now, now.AddMinutes(5), default));
        await idem.SetAsync("k", new DoneAction(ActionResult.Succeeded("ok"), now), default);
        await idem.RemoveAsync("k", default);
        Assert.Null(await idem.GetAsync("k", default));

        // IncidentWorkflow: Quiet plan with 0 steps & immediate zero-timeout approval skip.
        var ops = Substitute.For<IWorkflowOperations>();
        ops.UtcNow.Returns(now);
        ops.PlanAsync(Arg.Any<WorkflowInput>()).Returns(new PlanResult(new ResponsePlan("pb", [], []) { Quiet = true }, SoarMode.Enforce, TimeSpan.FromMinutes(30)));
        Assert.Empty(await IncidentWorkflow.RunAsync(new WorkflowInput(incident, "pb", "c"), "inst", ops));

        var zeroTimeoutOps = Substitute.For<IWorkflowOperations>();
        zeroTimeoutOps.UtcNow.Returns(now);
        var step = new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r");
        zeroTimeoutOps.PlanAsync(Arg.Any<WorkflowInput>()).Returns(new PlanResult(new ResponsePlan("pb", [step], []), SoarMode.Enforce, TimeSpan.Zero));
        var timedOutOutcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(incident, "pb", "c"), "inst", zeroTimeoutOps);
        Assert.Equal(GuardCodes.TimedOut, Assert.Single(timedOutOutcomes).Result.ErrorCode);
    }

    private sealed class TestServiceCollection : List<ServiceDescriptor>, IServiceCollection
    {
    }
}
