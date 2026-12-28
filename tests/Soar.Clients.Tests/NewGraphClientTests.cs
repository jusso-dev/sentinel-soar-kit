using System.Net;
using System.Text.Json.Nodes;
using Soar.Clients.Graph;
using Soar.Clients.Sentinel;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Clients.Tests;

public class NewGraphClientTests
{
    private const string Base = "https://graph.microsoft.com/v1.0/";
    private readonly StubHandler _stub = new();

    [Fact]
    public async Task Force_password_change_patches_only_the_flag()
    {
        _stub.Respond(HttpStatusCode.NoContent);
        await new GraphIdentityResponseClient(_stub.Client(Base)).SetForceChangePasswordAsync("u1", true, default);
        Assert.Equal((HttpMethod.Patch, $"{Base}users/u1", """{"passwordProfile":{"forceChangePasswordNextSignIn":true}}"""),
            (_stub.Requests[0].Method, _stub.Requests[0].Url, _stub.Requests[0].Body));
    }

    [Fact]
    public async Task Hunting_query_posts_query_and_iso_timespan_and_returns_results()
    {
        _stub.Respond(HttpStatusCode.OK, """{"schema":[{"name":"upn","type":"String"}],"results":[{"upn":"a@contoso.com","SignIns":3}]}""");
        var rows = await new GraphHuntingClient(_stub.Client(Base)).QueryAsync("EmailEvents | take 1", TimeSpan.FromDays(7), default);

        Assert.Equal($"{Base}security/runHuntingQuery", _stub.Requests[0].Url);
        var body = JsonNode.Parse(_stub.Requests[0].Body!)!;
        Assert.Equal(("EmailEvents | take 1", "P7D"), ((string?)body["query"], (string?)body["timespan"]));
        Assert.Equal("a@contoso.com", (string?)Assert.Single(rows)["upn"]);
        Assert.Equal(3, (int?)rows[0]["signIns"]); // Microsoft's pages show both cases
    }

    [Fact]
    public async Task Inbox_rules_map_conditions_and_actions()
    {
        _stub.Respond(HttpStatusCode.OK, """
            {"value":[{"id":"AQAAAJ5dZp8=","displayName":"..","isEnabled":true,
              "conditions":{"subjectContains":["invoice"],"fromAddresses":[{"emailAddress":{"address":"ceo@contoso.com"}}]},
              "actions":{"forwardTo":[{"emailAddress":{"name":"x","address":"x@evil.example"}}],"moveToFolder":"f1","markAsRead":true,"delete":false}}]}
            """);

        var rule = Assert.Single(await new GraphMailboxRuleClient(_stub.Client(Base)).ListInboxRulesAsync("a@contoso.com", default));

        Assert.Equal($"{Base}users/a%40contoso.com/mailFolders/inbox/messageRules", _stub.Requests[0].Url);
        Assert.Equal(["x@evil.example"], rule.ForwardTo);
        Assert.Equal(["invoice"], rule.SubjectContains);
        Assert.Equal(["ceo@contoso.com"], rule.FromAddresses);
        Assert.Equal(("f1", true, false), (rule.MoveToFolder, rule.MarkAsRead, rule.Delete));
    }

    [Fact]
    public async Task Inbox_rules_follow_every_page()
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[{"id":"r1","displayName":"First","isEnabled":true}],"@odata.nextLink":"{{Base}}users/u1/mailFolders/inbox/messageRules?$skip=10"}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":"r2","displayName":"Second","isEnabled":true}]}""");

        var rules = await new GraphMailboxRuleClient(_stub.Client(Base)).ListInboxRulesAsync("u1", default);

        Assert.Equal(["r1", "r2"], rules.Select(r => r.Id));
        Assert.Equal($"{Base}users/u1/mailFolders/inbox/messageRules?$skip=10", _stub.Requests[1].Url);
    }

    [Fact]
    public async Task Inbox_rule_delete_escapes_the_rule_id()
    {
        _stub.Respond(HttpStatusCode.NoContent);
        await new GraphMailboxRuleClient(_stub.Client(Base)).DeleteInboxRuleAsync("u1", "AQ/AA+=", default);
        Assert.Equal((HttpMethod.Delete, $"{Base}users/u1/mailFolders/inbox/messageRules/AQ%2FAA%2B%3D"), (_stub.Requests[0].Method, _stub.Requests[0].Url));
    }

    [Fact]
    public async Task Service_principal_lookup_by_app_id()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"sp1","appId":"app1","displayName":"Mail Helper","publisherName":"X","verifiedPublisher":{"displayName":null,"verifiedPublisherId":null}}""");
        var sp = await new GraphOAuthGrantClient(_stub.Client(Base)).GetServicePrincipalByAppIdAsync("app1", default);
        Assert.Equal(new ServicePrincipalInfo("sp1", "app1", "Mail Helper", "X", false), sp);
        Assert.StartsWith($"{Base}servicePrincipals(appId=%27app1%27)", _stub.Requests[0].Url, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Grants_are_filtered_by_client_and_deleted_by_id()
    {
        _stub.Respond(HttpStatusCode.OK, """{"value":[{"id":"g1","clientId":"sp1","consentType":"Principal","principalId":"u1","resourceId":"r1","scope":"Mail.Read offline_access"}]}""")
            .Respond(HttpStatusCode.NoContent);
        var client = new GraphOAuthGrantClient(_stub.Client(Base));

        var grant = Assert.Single(await client.ListGrantsForClientAsync("sp1", default));
        await client.DeleteGrantAsync("g1", default);

        Assert.Contains("$filter=clientId eq 'sp1'", Uri.UnescapeDataString(_stub.Requests[0].Url), StringComparison.Ordinal);
        Assert.Equal(new OAuthGrant("g1", "sp1", "Principal", "u1", "r1", "Mail.Read offline_access"), grant);
        Assert.Equal((HttpMethod.Delete, $"{Base}oauth2PermissionGrants/g1"), (_stub.Requests[1].Method, _stub.Requests[1].Url));
    }

    [Fact]
    public async Task Grants_follow_every_page()
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[{"id":"g1","clientId":"sp1","consentType":"Principal","principalId":"u1","resourceId":"r1","scope":"Mail.Read"}],"@odata.nextLink":"{{Base}}oauth2PermissionGrants?$skiptoken=abc"}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":"g2","clientId":"sp1","consentType":"Principal","principalId":"u2","resourceId":"r1","scope":"Mail.Read"}]}""");

        var grants = await new GraphOAuthGrantClient(_stub.Client(Base)).ListGrantsForClientAsync("sp1", default);

        Assert.Equal(["g1", "g2"], grants.Select(g => g.Id));
        Assert.Equal($"{Base}oauth2PermissionGrants?$skiptoken=abc", _stub.Requests[1].Url);
    }

    [Fact]
    public async Task Grants_refuse_paging_cycles()
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{Base}}oauth2PermissionGrants?$skiptoken=a"}""")
            .Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{Base}}oauth2PermissionGrants?$skiptoken=a"}""");

        await Assert.ThrowsAsync<Http.ApiException>(() => new GraphOAuthGrantClient(_stub.Client(Base)).ListGrantsForClientAsync("sp1", default));
    }

    [Fact]
    public async Task Inbox_rules_refuse_paging_cycles()
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{Base}}users/u1/mailFolders/inbox/messageRules?$skip=10"}""")
            .Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{Base}}users/u1/mailFolders/inbox/messageRules?$skip=10"}""");

        await Assert.ThrowsAsync<Http.ApiException>(() => new GraphMailboxRuleClient(_stub.Client(Base)).ListInboxRulesAsync("u1", default));
    }

    [Fact]
    public async Task Risk_level_defaults_to_none_when_user_isnt_risky()
    {
        _stub.Respond(HttpStatusCode.NotFound, "{}");
        Assert.Equal("none", await new GraphUserProfileClient(_stub.Client(Base)).GetRiskLevelAsync("u1", default));
    }

    [Fact]
    public async Task Risk_detections_are_read_newest_first_without_the_dismissed_ones()
    {
        _stub.Respond(HttpStatusCode.OK, $$"""
            {"value":[
              {"riskEventType":"unfamiliarFeatures","riskLevel":"low","riskState":"atRisk","detectedDateTime":"2026-11-10T01:00:00Z","ipAddress":null,"location":null},
              {"riskEventType":"leakedCredentials","riskLevel":"high","riskState":"dismissed","detectedDateTime":"2026-11-16T01:00:00Z"},
              {"riskEventType":"newCountry","riskLevel":"low","riskState":"confirmedSafe","detectedDateTime":"2026-11-16T02:00:00Z"}
            ],"@odata.nextLink":"{{Base}}identityProtection/riskDetections?$skiptoken=a"}
            """)
            .Respond(HttpStatusCode.OK, """
            {"value":[{"riskEventType":"anonymizedIPAddress","riskLevel":"medium","riskState":"atRisk","detectedDateTime":"2026-11-17T00:30:00Z","ipAddress":"203.0.113.50","location":{"city":"Lagos","state":"","countryOrRegion":"NG"}}]}
            """);

        var found = await new GraphUserProfileClient(_stub.Client(Base)).ListRiskDetectionsAsync("o'brien", new DateTimeOffset(2026, 10, 18, 11, 0, 0, TimeSpan.FromHours(11)), default);

        Assert.Equal(
            [
                new RiskDetection("anonymizedIPAddress", "medium", "atRisk", new DateTimeOffset(2026, 11, 17, 0, 30, 0, TimeSpan.Zero), "Lagos, NG", "203.0.113.50"),
                new RiskDetection("unfamiliarFeatures", "low", "atRisk", new DateTimeOffset(2026, 11, 10, 1, 0, 0, TimeSpan.Zero), null, null),
            ], found);
        Assert.Contains("$filter=userId eq 'o''brien' and detectedDateTime ge 2026-10-18T00:00:00Z&", Uri.UnescapeDataString(_stub.Requests[0].Url), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "{}")]
    [InlineData(HttpStatusCode.OK, "{}")]
    public async Task Unreadable_risk_detections_are_an_error_not_an_empty_list(HttpStatusCode status, string body)
    {
        _stub.Respond(status, body);
        await Assert.ThrowsAsync<Http.ApiException>(() => new GraphUserProfileClient(_stub.Client(Base)).ListRiskDetectionsAsync("u1", DateTimeOffset.UnixEpoch, default));
    }
}

public class IncidentCloseTests
{
    private readonly StubHandler _stub = new();

    private static string Incident(string status = "New") =>
        $$$"""{"etag":"\"e1\"","properties":{"title":"T","severity":"Low","status":"{{{status}}}","labels":[{"labelName":"x","labelType":"User"}],"incidentNumber":5,"createdTimeUtc":"2026-11-17T00:00:00Z","additionalData":{"alertsCount":1} }}""";

    private static readonly AssessedIncident Assessed = new(1, IncidentSeverity.Low);

    [Theory]
    [InlineData("Low", 2, "it has 2 alerts now")]
    [InlineData("High", 1, "its severity is High now")]
    [InlineData("Low", 1, null)]
    [InlineData("Informational", 0, null)]
    public async Task Only_closes_the_incident_that_was_assessed(string severity, int alerts, string? change)
    {
        var live = new JsonObject
        {
            ["etag"] = "\"e1\"",
            ["properties"] = new JsonObject { ["severity"] = severity, ["status"] = "New", ["additionalData"] = new JsonObject { ["alertsCount"] = alerts } },
        };
        _stub.Respond(HttpStatusCode.OK, live.ToJsonString()).Respond(HttpStatusCode.OK, "{}");
        var result = await new SentinelIncidentWriter(_stub.Client("https://management.azure.com/"), "2025-09-01")
            .CloseAsync(Kit.IncidentArmId, IncidentClassification.BenignPositive, "c", Assessed, default);

        if (change is null)
        {
            Assert.Null(result);
        }
        else
        {
            Assert.StartsWith(change, result, StringComparison.Ordinal);
        }

        Assert.Equal(change is null ? 2 : 1, _stub.Requests.Count);
    }

    /// <summary>Not knowing whether an alert was added isn't the same as knowing that none was.</summary>
    [Theory]
    [InlineData("""{"severity":"Low","status":"New"}""", "Sentinel didn't say how many alerts")]
    [InlineData("""{"severity":"Low","status":"New","additionalData":{}}""", "Sentinel didn't say how many alerts")]
    [InlineData("""{"severity":"Low","status":"New","additionalData":{"alertsCount":"two"}}""", "Sentinel didn't say how many alerts")]
    [InlineData("""{"status":"New","additionalData":{"alertsCount":1}}""", "Sentinel didn't say how severe")]
    [InlineData("""{"severity":"3","status":"New","additionalData":{"alertsCount":1}}""", "Sentinel didn't say how severe")]
    public async Task An_incident_that_cant_be_compared_isnt_closed(string live, string reason)
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"etag":"\"e1\"","properties":{{live}}}""");
        var result = await new SentinelIncidentWriter(_stub.Client("https://management.azure.com/"), "2025-09-01")
            .CloseAsync(Kit.IncidentArmId, IncidentClassification.BenignPositive, "c", Assessed, default);
        Assert.StartsWith(reason, result, StringComparison.Ordinal);
        Assert.Single(_stub.Requests);
    }

    [Fact]
    public async Task Close_sets_status_classification_and_keeps_labels()
    {
        _stub.Respond(HttpStatusCode.OK, Incident()).Respond(HttpStatusCode.OK, "{}");
        await new SentinelIncidentWriter(_stub.Client("https://management.azure.com/"), "2025-09-01")
            .CloseAsync(Kit.IncidentArmId, IncidentClassification.BenignPositive, "Known scanner", Assessed, default);

        var body = JsonNode.Parse(_stub.Requests[1].Body!)!;
        var p = body["properties"]!;
        Assert.Equal(("\"e1\"", "Closed", "BenignPositive", "SuspiciousButExpected", "Known scanner"),
            ((string?)body["etag"], (string?)p["status"], (string?)p["classification"], (string?)p["classificationReason"], (string?)p["classificationComment"]));
        Assert.Equal("x", (string?)p["labels"]![0]!["labelName"]);
        Assert.Null(p["incidentNumber"]);
        Assert.Null(p["createdTimeUtc"]);
    }

    [Fact]
    public async Task Already_closed_is_left_alone()
    {
        _stub.Respond(HttpStatusCode.OK, Incident("Closed"));
        await new SentinelIncidentWriter(_stub.Client("https://management.azure.com/"), "2025-09-01")
            .CloseAsync(Kit.IncidentArmId, IncidentClassification.FalsePositive, "c", Assessed, default);
        Assert.Single(_stub.Requests);
    }

    [Fact]
    public async Task Close_retries_on_etag_conflict()
    {
        _stub.Respond(HttpStatusCode.OK, Incident()).Respond(HttpStatusCode.PreconditionFailed, "{}")
            .Respond(HttpStatusCode.OK, Incident()).Respond(HttpStatusCode.OK, "{}");
        await new SentinelIncidentWriter(_stub.Client("https://management.azure.com/"), "2025-09-01")
            .CloseAsync(Kit.IncidentArmId, IncidentClassification.FalsePositive, "c", Assessed, default);
        Assert.Equal(4, _stub.Requests.Count);
        Assert.Equal("IncorrectAlertLogic", (string?)JsonNode.Parse(_stub.Requests[3].Body!)!["properties"]!["classificationReason"]);
    }
}

public class NotificationWorkflowClientTests
{
    [Fact]
    public async Task Posts_card_priority_and_email()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        var client = new NotificationWorkflowClient(new HttpClient(stub), new Uri("https://la.example/post-card?sig=SECRET"));

        await client.PostCardAsync(new JsonObject { ["type"] = "AdaptiveCard" }, true, new CardEmail(["soc@contoso.com"], "Weekly", "<p>hi</p>"), default);

        var body = JsonNode.Parse(stub.Requests[0].Body!)!;
        Assert.Equal(("AdaptiveCard", true, "soc@contoso.com", "Weekly"),
            ((string?)body["card"]!["type"], (bool)body["priority"]!, (string?)body["email"]!["to"]![0], (string?)body["email"]!["subject"]));
    }

    [Fact]
    public async Task Null_email_is_sent_as_null()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        await new NotificationWorkflowClient(new HttpClient(stub), new Uri("https://la.example/x")).PostCardAsync(new JsonObject(), false, null, default);
        Assert.Contains("\"email\":null", stub.Requests[0].Body, StringComparison.Ordinal);
        Assert.True(stub.ContentLengths[0] > 0, "Logic App triggers need Content-Length, not chunked encoding.");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadGateway, """{"error":"TeamsPostFailed","message":"The Teams card was not posted."}""", true)]
    [InlineData(HttpStatusCode.BadGateway, """{"error":{"code":"NoResponse"}}""", false)]
    [InlineData(HttpStatusCode.InternalServerError, """{"error":"TeamsPostFailed"}""", false)]
    public async Task Only_the_workflows_own_answer_means_the_email_still_went_out(HttpStatusCode status, string body, bool cardOnly)
    {
        var stub = new StubHandler().Respond(status, body);
        var ex = await Assert.ThrowsAnyAsync<Exception>(() =>
            new NotificationWorkflowClient(new HttpClient(stub), new Uri("https://la.example/x?sig=SECRET")).PostCardAsync(new JsonObject(), true, null, default));
        Assert.Equal(cardOnly, ex is Soar.Core.Abstractions.CardNotPostedException);
        Assert.DoesNotContain("SECRET", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Failure_never_leaks_the_sas()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Forbidden, "denied");
        var ex = await Assert.ThrowsAsync<Http.ApiException>(() =>
            new NotificationWorkflowClient(new HttpClient(stub), new Uri("https://la.example/x?sig=SECRET")).PostCardAsync(new JsonObject(), false, null, default));
        Assert.DoesNotContain("SECRET", ex.Message, StringComparison.Ordinal);
    }
}
