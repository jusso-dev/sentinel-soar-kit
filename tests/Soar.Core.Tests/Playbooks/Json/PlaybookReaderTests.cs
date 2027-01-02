using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Core.Tests.Playbooks.Json;

public class PlaybookReaderTests
{
    private static string Playbook(string trigger = """{ "everyIncident": true }""", string step = """{ "do": "revoke-sessions" }""", string extra = "", string id = "my-playbook") =>
        $$"""{ "id": "{{id}}", "name": "N", "description": "D", "owner": "O", "trigger": {{trigger}}, "steps": [ {{step}} ]{{extra}} }""";

    private static string Errors(string json) => string.Join("\n", PlaybookReader.Read(json).Errors);

    [Fact]
    public void Defaults_are_the_careful_ones()
    {
        var p = PlaybookReader.Read(Playbook(step: """{ "do": "revoke-sessions" }, { "do": "isolate-device" }""")).Playbook!;

        Assert.Equal(StepApproval.Automatic, p.Steps[0].Approval);
        Assert.Equal(StepApproval.Required, p.Steps[1].Approval);
        Assert.All(p.Steps, s => Assert.Equal(WhenUnknown.Skip, s.IfUnknown));
        Assert.Equal(PlaybookDefinition.DefaultMaxRunsPerHour, p.MaxRunsPerHour);
        Assert.Equal("N", p.Steps[0].Because);
    }

    /// <summary>A typo in "when" must never leave a step running without its condition.</summary>
    [Theory]
    [InlineData("""{ "do": "revoke-sessions", "wen": { "fact": "user.riskLevel", "is": "high" } }""", "Did you mean \"when\"?")]
    [InlineData("""{ "do": "revoke-sessions", "when": {} }""", "A condition needs")]
    [InlineData("""{ "do": "revoke-sessions", "when": [] }""", "empty")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel" } }""", "Say what user.riskLevel should be")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high", "isNot": "low" } }""", "Use only one")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": [] } }""", "empty")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.enabled", "is": "yes" } }""", "true or false")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "signIns.count", "atLeast": "many" } }""", "is a number")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.department", "atLeast": 3 } }""", "neither")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.jobTitle", "contains": ["Chief", ""] } }""", "is empty")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.jobTitle", "is": " " } }""", "is empty")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "signIns.count", "contains": 3 } }""", "works on text and lists")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "anyOf": { "fact": "user.enabled", "is": true } } }""", "square brackets")]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "lookup.nope.rows", "atLeast": 1 } }""", "no lookup called \"nope\"")]
    [InlineData("""{ "do": "revoke-sessions", "to": "usersWhoClicked", "when": { "fact": "user.riskLevel", "is": "high" } }""", "not for usersWhoClicked")]
    [InlineData("""{ "do": "isolate-device", "approval": "automatic" }""", "always needs a person")]
    [InlineData("""{ "do": "isolate-device", "to": "accounts" }""", "Use devices")]
    [InlineData("""{ "do": "isolate-device", "with": { "isolationType": "Half" } }""", "Full or Selective")]
    [InlineData("""{ "do": "disable-user", "with": { "force": true } }""", "has no settings")]
    [InlineData("""{ "do": "notify-teams", "approval": "required", "with": { "message": "x" } }""", "never waits")]
    [InlineData("""{ "do": "notify-teams", "with": { "message": "{{user.nme}}" } }""", "Did you mean \"user.name\"?")]
    [InlineData("""{ "do": "notify-teams", "with": { "message": "x", "emailTo": ["nobody"] } }""", "isn't an email address")]
    [InlineData("""{ "do": "tag-incident", "with": { "tags": ["SOAR-clean"] } }""", "can't start with")]
    [InlineData("""{ "do": "assign-incident", "with": { "owner": "Justin" } }""", "sign-in name")]
    [InlineData("""{ "do": "format-disk" }""", "no action called")]
    public void Mistakes_in_a_step_are_errors(string step, string expected) => Assert.Contains(expected, Errors(Playbook(step: step)), StringComparison.Ordinal);

    [Theory]
    [InlineData("{}", "run on every incident")]
    [InlineData("""{ "severity": [] }""", "run on every incident")]
    [InlineData("""{ "notTagged": ["x"] }""", "run on every incident")]
    [InlineData("""{ "everyIncident": true, "severity": ["High"] }""", "Remove one or the other")]
    [InlineData("""{ "alertNameContains": ["a"] }""", "too short")]
    [InlineData("""{ "severity": ["Critical"] }""", "not \"Critical\"")]
    [InlineData("""{ "mustHave": ["user"] }""", "isn't something an incident can have")]
    [InlineData("""{ "severity": "High" }""", "square brackets")]
    public void Mistakes_in_a_trigger_are_errors(string trigger, string expected) => Assert.Contains(expected, Errors(Playbook(trigger)), StringComparison.Ordinal);

    [Theory]
    [InlineData("respond-user")]
    [InlineData("respond-anything")]
    [InlineData("notify")]
    [InlineData("rollback")]
    [InlineData("Has Spaces")]
    [InlineData("-x")]
    public void Ids_that_clash_or_are_malformed_are_refused(string id) => Assert.NotEmpty(Errors(Playbook(id: id)));

    [Theory]
    [InlineData("not json", "isn't valid JSON")]
    [InlineData("[]", "curly brackets")]
    [InlineData("""{ "id": "a", "id": "b" }""", "isn't valid JSON")]
    public void Broken_files_say_so(string json, string expected) => Assert.Contains(expected, Errors(json), StringComparison.Ordinal);

    [Fact]
    public void Duplicate_settings_are_refused_rather_than_the_last_one_winning() =>
        Assert.NotEmpty(Errors(Playbook(step: """{ "do": "revoke-sessions", "when": { "fact": "user.enabled", "is": true }, "when": { "fact": "user.enabled", "is": false } }""")));

    [Theory]
    [InlineData("externaldata(x:string)['https://evil.example/']", "externaldata")]
    [InlineData("external_data(x:string)['https://evil.example/']", "external_data")]
    [InlineData("print x = 1 | evaluate http_request('https://evil.example')", "http_request")]
    [InlineData("SigninLogs | evaluate python('x')", "python")]
    [InlineData("SigninLogs | evaluate hint.distribution = per_node python('x')", "python")]
    [InlineData("SigninLogs | evaluate hint.distribution = 'per_node' http_request('https://evil.example')", "http_request")]
    [InlineData("SigninLogs | evaluate (bad)", "evaluate")]
    [InlineData("cluster('other').database('x').T", "cluster")]
    [InlineData("cluster // sneaky\n ('other').database('x').T", "cluster")]
    [InlineData("workspace(\"other\").SigninLogs", "workspace")]
    [InlineData("macro-expand g as X (X | count)", "macro-expand")]
    [InlineData(".drop table X", "management command")]
    [InlineData("// harmless comment\n.drop table X", "management command")]
    [InlineData("let x = 1; .show tables", "management command")]
    [InlineData("SigninLogs | take 9999; print 1", "Only let statements")]
    [InlineData("set notruncation; SigninLogs | count", "Only let statements")]
    [InlineData("set notruncation", "set, alias, declare, or restrict")]
    [InlineData("SigninLogs | count;", "semicolon")]
    [InlineData("SigninLogs | count; // trailing", "semicolon")]
    [InlineData("let accounts = dynamic([]); SigninLogs | where UserPrincipalName in (accounts)", "can't define it")]
    public void Lookups_cant_reach_outside_the_tenant(string query, string expected) => Assert.Contains(expected, string.Join("\n", LookupQuery.Check(query)), StringComparison.Ordinal);

    [Theory]
    [InlineData("SigninLogs | evaluate bag_unpack(DeviceDetail)")]
    [InlineData("SigninLogs | evaluate hint.distribution = per_node bag_unpack(DeviceDetail)")]
    [InlineData("let recent = 1h; SigninLogs | where TimeGenerated > ago(recent)")]
    [InlineData("AppServiceHTTPLogs | summarize count() by app = CsHost")]
    [InlineData("SigninLogs | where Message contains \"https://example.com\" and Details != \"workspace(x)\"")]
    public void Ordinary_queries_are_fine(string query) => Assert.Empty(LookupQuery.Check(query));

    [Fact]
    public void Playbook_bundle_rejects_numeric_mode_strings()
    {
        const string tenant = "12345678-aaaa-bbbb-cccc-1234567890ab";
        var bundle = $$"""
            { "formatVersion": 1, "tenantId": "{{tenant}}", "commit": "abc",
              "playbooks": [ { "mode": "3", "definition": {{Playbook()}} } ] }
            """;
        var set = PlaybookBundle.Read(bundle, tenant, out var error);
        Assert.Null(error);
        Assert.Empty(set!.Playbooks);
        Assert.Single(set.Rejected);
    }

    [Fact]
    public void Lookup_values_from_the_incident_cant_change_the_query()
    {
        var incident = new IncidentContext
        {
            IncidentArmId = "x",
            Indicators = [new(IndicatorType.Url, "https://x.example/') | union SecurityIncident //")],
        };
        var query = LookupQuery.Build("T | where Url in (urls) // note", incident);

        Assert.DoesNotContain("SecurityIncident", query, StringComparison.Ordinal);
        Assert.StartsWith("let urls = parse_json(base64_decode_tostring(\"", query, StringComparison.Ordinal);
        // The trailing comment must not comment out the row cap.
        Assert.EndsWith("// note\n| take 1001", query, StringComparison.Ordinal);
        Assert.DoesNotContain("let accounts", query, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "alertNameContains": ["TRAVEL"] }""", true)]
    [InlineData("""{ "alertNameContains": ["phish", "travel"] }""", true)]
    [InlineData("""{ "alertNameContains": ["travel"], "severity": ["Low"] }""", false)]
    [InlineData("""{ "products": ["Azure Active Directory Identity Protection"] }""", true)]
    [InlineData("""{ "mustHave": ["account", "ip"] }""", true)]
    [InlineData("""{ "mustHave": ["account", "device"] }""", false)]
    [InlineData("""{ "severity": ["High"], "notTagged": ["keep"] }""", true)]
    [InlineData("""{ "tagged": ["vip"] }""", false)]
    [InlineData("""{ "tactics": ["InitialAccess"] }""", false)]
    [InlineData("""{ "everyIncident": true }""", true)]
    public void Triggers_match(string trigger, bool expected) =>
        Assert.Equal(expected, PlaybookReader.Read(Playbook(trigger)).Playbook!.Trigger.Matches(Soar.Testing.Fixtures.Incident("identity-high")));

    [Theory]
    [InlineData("""{ "alertNameContains": ["anomalous token"] }""", "Anomalous Token")]
    [InlineData("""{ "products": ["Microsoft Defender for Endpoint"] }""", "Malware was detected on a device")]
    [InlineData("""{ "tactics": ["InitialAccess"] }""", "Email messages containing malicious URL removed after delivery")]
    // Each of these is on the incident, but not on one alert.
    [InlineData("""{ "alertNameContains": ["malware"], "products": ["Microsoft Entra ID Protection"] }""", null)]
    [InlineData("""{ "alertNameContains": ["anomalous token"], "tactics": ["Execution"] }""", null)]
    // The words in the title Defender made up.
    [InlineData("""{ "alertNameContains": ["multi-stage"] }""", null)]
    public void Triggers_look_at_one_alert_at_a_time(string trigger, string? alert)
    {
        var match = PlaybookReader.Read(Playbook(trigger)).Playbook!.Trigger.Match(Soar.Testing.Fixtures.Incident("merged"));
        Assert.Equal(alert is not null, match.Applies);
        Assert.Equal(alert, match.Alerts.SingleOrDefault()?.Name);
    }

    [Fact]
    public void A_trigger_that_isnt_about_alerts_covers_all_of_them() =>
        Assert.Equal(3, PlaybookReader.Read(Playbook("""{ "severity": ["High"] }""")).Playbook!.Trigger.Match(Soar.Testing.Fixtures.Incident("merged")).Alerts.Count);

    [Fact]
    public void An_incident_made_by_hand_matches_on_its_title()
    {
        var trigger = PlaybookReader.Read(Playbook("""{ "alertNameContains": ["travel"] }""")).Playbook!.Trigger;
        Assert.True(trigger.Matches(new IncidentContext { IncidentArmId = "x", Title = "Impossible travel for alice" }));
        Assert.False(trigger.Matches(new IncidentContext { IncidentArmId = "x", Title = "Impossible travel for alice", Alerts = [new("a", "Something else")] }));
    }

    [Fact]
    public void The_old_title_setting_says_what_to_use_instead() =>
        Assert.Contains(PlaybookReader.Read(Playbook("""{ "titleContains": ["travel"] }""")).Errors, e => e.Message.Contains("alertNameContains", StringComparison.Ordinal));

    [Fact]
    public void Deciding_on_the_title_is_a_warning()
    {
        var read = PlaybookReader.Read(Playbook("""{ "everyIncident": true }""", """{ "do": "revoke-sessions", "when": { "fact": "incident.title", "contains": "travel" } }"""));
        Assert.True(read.Valid);
        Assert.Contains(read.Issues, i => i.IsWarning && i.Message.Contains("incident.alertNames", StringComparison.Ordinal));
    }

    [Fact]
    public void Tactics_come_from_the_incident_payload()
    {
        var json = Soar.Testing.Fixtures.Json("identity-high").Replace("\"alertsCount\": 1,", "\"alertsCount\": 1, \"tactics\": [\"InitialAccess\"],", StringComparison.Ordinal);
        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.True(PlaybookReader.Read(Playbook("""{ "tactics": ["InitialAccess"] }""")).Playbook!.Trigger.Matches(incident!));
    }

    [Fact]
    public void Test_incident_rejects_invalid_device_names_and_non_finite_condition_numbers()
    {
        var badDevice = Errors(Playbook(extra: """, "tests": [ { "name": "t", "incident": { "alertName": "a", "devices": ["bad host!"] }, "expect": {} } ]"""));
        Assert.Contains("isn't a device name", badDevice, StringComparison.Ordinal);

        var nonFinite = Errors(Playbook(step: """{ "do": "revoke-sessions", "when": { "fact": "signIns.count", "atLeast": 1e309 } }"""));
        Assert.Contains("Use text, a number", nonFinite, StringComparison.Ordinal);
    }

    [Fact]
    public void Playbook_text_truncation_never_splits_a_surrogate_pair()
    {
        var context = new FactContext(new IncidentContext { IncidentArmId = "x", Title = "Alert 🔥🔥" }, new Soar.Core.Options.SoarOptions());
        var rendered = PlaybookText.Render("{{incident.title}}", context, max: 8);
        Assert.DoesNotContain(rendered, char.IsHighSurrogate);
        Assert.EndsWith("…", rendered, StringComparison.Ordinal);
        Assert.Equal("…", PlaybookText.Render("hello", context, max: 1));
    }

    [Theory]
    [InlineData(1000, true)]
    [InlineData(1001, false)]
    public void Rows_cant_be_compared_with_more_than_are_counted(int most, bool valid)
    {
        var read = PlaybookReader.Read(Playbook(step: $$"""{ "do": "revoke-sessions", "when": { "fact": "lookup.x.rows", "atMost": {{most}} } }""",
            extra: """, "lookups": [ { "name": "x", "source": "defender", "query": "DeviceEvents" } ]"""));
        Assert.Equal(valid, read.Valid);
        Assert.Equal(!valid, read.Errors.Any(e => e.Message.Contains("only counted up to 1000", StringComparison.Ordinal)));
    }

    private static string Warnings(string json) => string.Join("\n", PlaybookReader.Read(json).Issues.Where(i => i.IsWarning));

    [Theory]
    [InlineData("""{ "alertNameContains": ["travel"], "tagged": ["vip"], "notTagged": ["VIP"] }""", "both tagged and notTagged")]
    [InlineData("""{ "alertNameContains": ["impossible travel", "Impossible Travel"], "mustHave": ["account"] }""", "more than once")]
    [InlineData("""{ "alertNameContains": ["travel", "impossible travel"], "mustHave": ["account"] }""", "already covered by \"travel\"")]
    public void Trigger_authoring_mistakes_are_warnings(string trigger, string expected)
    {
        var read = PlaybookReader.Read(Playbook(trigger, """{ "do": "revoke-sessions" }"""));
        Assert.True(read.Valid);
        Assert.Contains(expected, Warnings(Playbook(trigger, """{ "do": "revoke-sessions" }""")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "alertNameContains": ["travel"] }""", """{ "do": "revoke-sessions" }""", "\"account\"")]
    [InlineData("""{ "alertNameContains": ["tamper"] }""", """{ "do": "isolate-device" }""", "\"device\"")]
    [InlineData("""{ "alertNameContains": ["malware"], "mustHave": ["device"] }""", """{ "do": "quarantine-file" }""", "\"device\" and \"file\"")]
    [InlineData("""{ "alertNameContains": ["phish"] }""", """{ "do": "soft-delete-email" }""", "\"email\"")]
    [InlineData("""{ "alertNameContains": ["ioc"] }""", """{ "do": "block-indicator" }""", "\"ip\", \"domain\", \"url\" or \"file\"")]
    [InlineData("""{ "alertNameContains": ["tamper"], "mustHave": ["account"] }""", """{ "do": "isolate-device" }""", "\"device\"")]
    public void Missing_mustHave_for_entity_steps_is_a_warning(string trigger, string step, string expected)
    {
        var json = Playbook(trigger, step);
        var read = PlaybookReader.Read(json);
        Assert.True(read.Valid);
        Assert.Contains(expected, Warnings(json), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "alertNameContains": ["travel"], "mustHave": ["account"] }""", """{ "do": "revoke-sessions" }""")]
    [InlineData("""{ "alertNameContains": ["dump"], "mustHave": ["device"] }""", """{ "do": "isolate-device" }, { "do": "revoke-sessions", "approval": "required" }""")]
    [InlineData("""{ "alertNameContains": ["malware"], "mustHave": ["device", "file"] }""", """{ "do": "quarantine-file" }""")]
    [InlineData("""{ "alertNameContains": ["ioc"], "mustHave": ["ip"] }""", """{ "do": "block-indicator" }""")]
    [InlineData("""{ "severity": ["High"] }""", """{ "do": "notify-teams", "with": { "message": "High severity alert." } }""")]
    public void Covered_mustHave_and_incident_only_playbooks_have_no_mustHave_warning(string trigger, string step)
    {
        var read = PlaybookReader.Read(Playbook(trigger, step));
        Assert.True(read.Valid);
        Assert.DoesNotContain(read.Issues, i => i.IsWarning && i.Message.Contains("mustHave", StringComparison.Ordinal));
    }

    [Fact]
    public void Shadowed_steps_warn_while_conditional_before_fallback_and_distinct_parameters_do_not()
    {
        const string Trigger = """{ "alertNameContains": ["travel"], "mustHave": ["account"] }""";

        var shadowedConditional = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "revoke-sessions" }, { "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } }"""));
        Assert.True(shadowedConditional.Valid);
        Assert.Contains(shadowedConditional.Issues, i => i.IsWarning && i.Where == "step 2 (revoke-sessions)" && i.Message.Contains("Put the conditional step first", StringComparison.Ordinal));

        var duplicateUnconditional = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "revoke-sessions" }, { "do": "revoke-sessions", "approval": "required" }"""));
        Assert.True(duplicateUnconditional.Valid);
        Assert.Contains(duplicateUnconditional.Issues, i => i.IsWarning && i.Where == "step 2 (revoke-sessions)" && i.Message.Contains("duplicates step 1", StringComparison.Ordinal));

        var validFallback = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } }, { "do": "revoke-sessions", "approval": "required" }"""));
        Assert.True(validFallback.Valid);
        Assert.Empty(validFallback.Issues);

        var distinctTasks = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "add-incident-task", "with": { "title": "First" } }, { "do": "add-incident-task", "with": { "title": "Second" } }"""));
        Assert.True(distinctTasks.Valid);
        Assert.Empty(distinctTasks.Issues);
    }

    [Theory]
    [InlineData("{{user.name}} has been signed out.", true)]
    [InlineData("{{device.name}} was isolated automatically.", true)]
    [InlineData("The account is now disabled.", true)]
    [InlineData("Possible stolen session for {{user.name}}. The incident's comment says whether they were signed out.", false)]
    [InlineData("Possible ransomware on {{device.name}}. Answer the approval card to isolate it.", false)]
    public void Teams_card_claiming_an_action_was_already_taken_is_a_warning(string message, bool shouldWarn)
    {
        var read = PlaybookReader.Read(Playbook("""{ "severity": ["High"] }""", $$"""{ "do": "notify-teams", "with": { "message": "{{message}}" } }"""));
        Assert.True(read.Valid);
        Assert.Equal(shouldWarn, read.Issues.Any(i => i.IsWarning && i.Where == "step 1 (notify-teams), message"));
    }

    [Theory]
    [InlineData("""{ "do": "revoke-sessions" }""", true)]
    [InlineData("""{ "do": "close-incident", "with": { "classification": "BenignPositive", "comment": "auto" } }""", true)]
    [InlineData("""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } }""", false)]
    [InlineData("""{ "do": "revoke-sessions", "approval": "required" }""", false)]
    [InlineData("""{ "do": "isolate-device" }""", false)]
    [InlineData("""{ "do": "notify-teams", "with": { "message": "New incident." } }""", false)]
    public void Unconditional_automatic_action_on_everyIncident_is_a_warning(string step, bool shouldWarn)
    {
        var read = PlaybookReader.Read(Playbook("""{ "everyIncident": true }""", step));
        Assert.True(read.Valid);
        Assert.Equal(shouldWarn, read.Issues.Any(i => i.IsWarning && i.Message.Contains("automatically on every incident", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("""[{ "fact": "signIns.count", "atLeast": 10 }, { "fact": "signIns.count", "atMost": 5 }]""", "can never both be true")]
    [InlineData("""[{ "fact": "user.riskLevel", "atLeast": "high" }, { "fact": "user.riskLevel", "atMost": "low" }]""", "can never both be true")]
    [InlineData("""[{ "fact": "user.enabled", "is": true }, { "fact": "user.enabled", "is": false }]""", "contradict each other")]
    [InlineData("""[{ "fact": "user.riskLevel", "is": "high" }, { "fact": "user.riskLevel", "isNot": "high" }]""", "contradict each other")]
    [InlineData("""[{ "fact": "signIns.count", "is": 2 }, { "fact": "signIns.count", "atLeast": 5 }]""", "contradict each other")]
    [InlineData("""{ "allOf": [{ "fact": "user.riskLevel", "is": "low" }, { "allOf": [{ "fact": "user.riskLevel", "atLeast": "high" }] }] }""", "contradict each other")]
    public void Contradictory_conditions_on_the_same_fact_are_warnings(string when, string expected)
    {
        var read = PlaybookReader.Read(Playbook("""{ "alertNameContains": ["travel"], "mustHave": ["account"] }""",
            $$"""{ "do": "revoke-sessions", "when": {{when}} }"""));
        Assert.True(read.Valid);
        Assert.Contains(read.Issues, i => i.IsWarning && i.Message.Contains(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void Valid_multi_conditions_multi_user_incident_steps_and_multi_row_lookups_do_not_warn()
    {
        const string Trigger = """{ "alertNameContains": ["travel"], "mustHave": ["account"] }""";

        var validRange = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "revoke-sessions", "when": [{ "fact": "signIns.count", "atLeast": 1 }, { "fact": "signIns.count", "atMost": 10 }, { "fact": "user.riskLevel", "is": ["medium", "high"] }, { "fact": "user.riskLevel", "isNot": "medium" }] }"""));
        Assert.Empty(validRange.Issues);

        // On an incident-scoped step, user facts are evaluated across all accounts on the incident, so two different values can both match.
        var multiUser = PlaybookReader.Read(Playbook("""{ "severity": ["High"] }""",
            """{ "do": "notify-teams", "when": [{ "fact": "user.riskLevel", "is": "high" }, { "fact": "user.riskLevel", "is": "low" }], "with": { "message": "Mixed risk incident." } }"""));
        Assert.Empty(multiUser.Issues);

        // A KQL lookup column can contain multiple rows with different values.
        var multiRowLookup = PlaybookReader.Read(Playbook(Trigger,
            """{ "do": "revoke-sessions", "when": [{ "fact": "lookup.q.ResultType", "is": "0" }, { "fact": "lookup.q.ResultType", "is": "500121" }] }""",
            extra: """, "lookups": [ { "name": "q", "source": "sentinel", "query": "SigninLogs | project ResultType" } ]"""));
        Assert.Empty(multiRowLookup.Issues);
    }
}
