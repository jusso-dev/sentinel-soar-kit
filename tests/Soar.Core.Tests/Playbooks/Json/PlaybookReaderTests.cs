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
    [InlineData("""{ "titleContains": ["a"] }""", "too short")]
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
    [InlineData("print x = 1 | evaluate http_request('https://evil.example')", "http_request")]
    [InlineData("SigninLogs | evaluate python('x')", "python")]
    [InlineData("cluster('other').database('x').T", "cluster")]
    [InlineData("workspace(\"other\").SigninLogs", "workspace")]
    [InlineData(".drop table X", "management command")]
    [InlineData("SigninLogs | count;", "semicolon")]
    [InlineData("let accounts = dynamic([]); SigninLogs | where UserPrincipalName in (accounts)", "can't define it")]
    public void Lookups_cant_reach_outside_the_tenant(string query, string expected) => Assert.Contains(expected, string.Join("\n", LookupQuery.Check(query)), StringComparison.Ordinal);

    [Theory]
    [InlineData("SigninLogs | evaluate bag_unpack(DeviceDetail)")]
    [InlineData("let recent = 1h; SigninLogs | where TimeGenerated > ago(recent)")]
    [InlineData("AppServiceHTTPLogs | summarize count() by app = CsHost")]
    public void Ordinary_queries_are_fine(string query) => Assert.Empty(LookupQuery.Check(query));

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
        Assert.EndsWith("// note\n| take 50", query, StringComparison.Ordinal);
        Assert.DoesNotContain("let accounts", query, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "titleContains": ["TRAVEL"] }""", true)]
    [InlineData("""{ "titleContains": ["phish", "travel"] }""", true)]
    [InlineData("""{ "titleContains": ["travel"], "severity": ["Low"] }""", false)]
    [InlineData("""{ "products": ["Azure Active Directory Identity Protection"] }""", true)]
    [InlineData("""{ "mustHave": ["account", "ip"] }""", true)]
    [InlineData("""{ "mustHave": ["account", "device"] }""", false)]
    [InlineData("""{ "severity": ["High"], "notTagged": ["keep"] }""", true)]
    [InlineData("""{ "tagged": ["vip"] }""", false)]
    [InlineData("""{ "tactics": ["InitialAccess"] }""", false)]
    [InlineData("""{ "everyIncident": true }""", true)]
    public void Triggers_match(string trigger, bool expected) =>
        Assert.Equal(expected, PlaybookReader.Read(Playbook(trigger)).Playbook!.Trigger.Matches(Soar.Testing.Fixtures.Incident("identity-high")));

    [Fact]
    public void Tactics_come_from_the_incident_payload()
    {
        var json = Soar.Testing.Fixtures.Json("identity-high").Replace("\"alertsCount\": 1,", "\"alertsCount\": 1, \"tactics\": [\"InitialAccess\"],", StringComparison.Ordinal);
        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.True(PlaybookReader.Read(Playbook("""{ "tactics": ["InitialAccess"] }""")).Playbook!.Trigger.Matches(incident!));
    }
}
