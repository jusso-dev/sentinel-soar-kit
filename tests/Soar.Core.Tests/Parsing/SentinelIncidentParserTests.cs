using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Testing;

namespace Soar.Core.Tests.Parsing;

/// <summary>Contract tests for the Logic App payload shape (DESIGN.md 11.4).</summary>
public class SentinelIncidentParserTests
{
    public static TheoryData<string> AllFixtures => [.. Fixtures.Names];

    [Theory]
    [MemberData(nameof(AllFixtures))]
    public void Every_fixture_parses(string name)
    {
        var incident = Fixtures.Incident(name);
        Assert.True(SentinelIncidentParser.IsIncidentArmId(incident.IncidentArmId));
        Assert.NotEmpty(incident.Title);
    }

    [Fact]
    public void Identity_fixture_yields_account_and_ip()
    {
        var incident = Fixtures.Incident("identity-high");

        Assert.Equal(101, incident.IncidentNumber);
        Assert.Equal(IncidentSeverity.High, incident.Severity);
        Assert.Equal(["Microsoft Entra ID Protection"], incident.ProductNames);
        var account = Assert.Single(incident.Accounts);
        Assert.Equal(Kit.AliceUpn, account.Upn);
        Assert.Equal(Kit.AliceId, account.ObjectId);
        Assert.Equal(Kit.AliceId, account.TargetId);
        Assert.Equal(new IndicatorEntity(IndicatorType.IpAddress, "203.0.113.50"), Assert.Single(incident.Indicators));
    }

    [Fact]
    public void Account_without_object_id_targets_the_upn()
    {
        var account = Assert.Single(Fixtures.Incident("identity-medium").Accounts);
        Assert.Null(account.ObjectId);
        Assert.Equal(Kit.BobUpn, account.TargetId);
    }

    [Fact]
    public void Host_uses_the_defender_machine_id_and_hash_is_lower_cased()
    {
        var incident = Fixtures.Incident("device-malware");
        var host = Assert.Single(incident.Hosts);
        Assert.Equal(Kit.Workstation, host.MachineId);
        Assert.Equal("WS-0042.corp.contoso.com", host.HostName);
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", Assert.Single(incident.Indicators).Value);
    }

    [Fact]
    public void Mail_messages_keep_one_entry_per_recipient()
    {
        var incident = Fixtures.Incident("phish-malicious");
        Assert.Equal(2, incident.MailMessages.Count);
        Assert.All(incident.MailMessages, m =>
        {
            Assert.Equal("73ca4154-58d8-43d0-a890-08dc18c52e6d", m.NetworkMessageId);
            Assert.Equal("billing@evil-invoices.example", m.Sender);
            Assert.Equal(["Phish"], m.Threats);
        });
    }

    [Fact]
    public void Hostile_entities_are_dropped_and_reported_and_good_ones_kept()
    {
        var incident = Fixtures.Incident("malformed-entities");

        var account = Assert.Single(incident.Accounts);
        Assert.Equal("dddddddd-1111-2222-3333-444444444444", account.ObjectId);
        Assert.Empty(incident.Hosts);
        Assert.Empty(incident.Indicators);
        Assert.Empty(incident.MailMessages);
        Assert.Equal(6, incident.RejectedEntities.Count);
    }

    [Fact]
    public void Duplicate_entities_are_collapsed()
    {
        var json = Fixtures.Json("identity-high").Replace(
            "\"relatedEntities\": [",
            "\"relatedEntities\": [ { \"kind\": \"Account\", \"properties\": { \"aadUserId\": \"AAAAAAAA-1111-2222-3333-444444444444\" } },",
            StringComparison.Ordinal);
        Assert.True(SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.Single(incident!.Accounts);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"object\": \"x\"}")]
    [InlineData("{\"object\": {\"id\": \"/subscriptions/x\"}}")]
    [InlineData("{\"object\": {\"id\": \"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm/providers/Microsoft.SecurityInsights/Incidents/1\"}}")]
    public void Rejects_payloads_that_are_not_sentinel_incidents(string json)
    {
        Assert.False(SentinelIncidentParser.TryParse(json, out var incident, out var error));
        Assert.Null(incident);
        Assert.NotNull(error);
    }

    [Fact]
    public void Missing_properties_still_parses_with_defaults()
    {
        var json = $"{{\"object\": {{\"id\": \"{Kit.IncidentArmId}\"}}}}";
        Assert.True(SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.Equal(IncidentSeverity.Informational, incident!.Severity);
        Assert.Empty(incident.Accounts);
    }

    [Fact]
    public void Numeric_severity_strings_are_not_accepted_as_enum_values()
    {
        var json = Fixtures.Json("identity-high").Replace("\"severity\": \"High\"", "\"severity\": \"3\"", StringComparison.Ordinal);
        Assert.True(SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.Equal(IncidentSeverity.Informational, incident!.Severity);
    }

    [Fact]
    public void Deeply_nested_json_is_rejected()
    {
        var json = new string('[', 100) + new string(']', 100);
        Assert.False(SentinelIncidentParser.TryParse(json, out _, out _));
    }

    [Fact]
    public void Arm_id_check_is_case_insensitive_on_segment_names() =>
        Assert.True(SentinelIncidentParser.IsIncidentArmId(Kit.IncidentArmId.ToLowerInvariant()));

    [Theory]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-sec", true)]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-sec/", true)]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-sec/providers/Microsoft.SecurityInsights/Incidents/1", false)]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-sec", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Workspace_resource_id_is_validated(string? id, bool expected) =>
        Assert.Equal(expected, SentinelIncidentParser.IsWorkspaceResourceId(id));

    [Theory]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel", true)]
    [InlineData("/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/RESOURCEGROUPS/RG-SENTINEL/PROVIDERS/MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/LAW-SENTINEL/", true)]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel2", false)]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentine", false)]
    [InlineData("/subscriptions/99999999-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel", false)]
    [InlineData("not-a-workspace", false)]
    [InlineData("", false)]
    public void Incident_workspace_check_matches_exact_workspace_and_fails_closed(string workspace, bool expected) =>
        Assert.Equal(expected, SentinelIncidentParser.IsInWorkspace(Kit.IncidentArmId, workspace));
}

public class NewEntityParsingTests
{
    [Fact]
    public void Cloud_application_and_defender_url_are_parsed()
    {
        var incident = Fixtures.Incident("oauth-consent");
        var app = Assert.Single(incident.Applications);
        Assert.Equal(("7a7a7a7a-1111-2222-3333-444444444444", "Mail Helper Pro"), (app.AppId, app.Name));
        Assert.Equal(2, incident.Accounts.Count);
        Assert.StartsWith("https://security.microsoft.com/incidents/111", incident.IncidentUrl, StringComparison.Ordinal);
        Assert.Contains("soar-oauth-consent", incident.Labels);
    }

    [Fact]
    public void Non_guid_app_ids_are_rejected()
    {
        var json = Fixtures.Json("oauth-consent").Replace("7a7a7a7a-1111-2222-3333-444444444444", "11161", StringComparison.Ordinal);
        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.Empty(incident!.Applications);
        Assert.Contains(incident.RejectedEntities, r => r.StartsWith("CloudApplication", StringComparison.Ordinal));
    }

    [Fact]
    public void Unsafe_incident_urls_are_dropped()
    {
        var json = Fixtures.Json("oauth-consent")
            .Replace("https://security.microsoft.com/incidents/111", "https://evil.example/incidents/111", StringComparison.Ordinal)
            .Replace("https://portal.azure.com/", "javascript:alert(1)//", StringComparison.Ordinal);
        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(json, out var incident, out _));
        Assert.Null(incident!.IncidentUrl);
    }
}

public class CustomDetailAppIdTests
{
    [Fact]
    public void Oauth_app_id_comes_from_custom_details_when_the_entity_only_has_the_mdca_id()
    {
        var incident = Fixtures.Incident("oauth-consent-analytics");
        Assert.Equal("7a7a7a7a-1111-2222-3333-444444444444", Assert.Single(incident.Applications).AppId);
        Assert.DoesNotContain(incident.RejectedEntities, r => r.StartsWith("CloudApplication", StringComparison.Ordinal));
    }

    [Fact]
    public void Entity_app_id_wins_over_custom_details()
    {
        var incident = Fixtures.Incident("oauth-consent");
        Assert.Equal("7a7a7a7a-1111-2222-3333-444444444444", Assert.Single(incident.Applications).AppId);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"AppId\":\"11161\"}")]
    [InlineData("{\"AppId\":[1,2]}")]
    [InlineData("[]")]
    public void Bad_custom_details_are_ignored(string details)
    {
        var json = Fixtures.Json("oauth-consent-analytics");
        var doc = System.Text.Json.Nodes.JsonNode.Parse(json)!;
        doc["object"]!["properties"]!["alerts"]![0]!["properties"]!["additionalData"]!["Custom Details"] = details;

        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(doc.ToJsonString(), out var incident, out _));
        Assert.Empty(incident!.Applications);
        Assert.Contains(incident.RejectedEntities, r => r.StartsWith("CloudApplication", StringComparison.Ordinal));
    }
}

public class AlertParsingTests
{
    [Fact]
    public void Alerts_are_read_from_the_payload()
    {
        var incident = Fixtures.Incident("oauth-consent-analytics");
        var alert = Assert.Single(incident.Alerts);
        Assert.Equal(("d0d0d0d0-0115-4000-8000-000000000115", "Risky OAuth consent (analytics rule)", "SOAR: risky OAuth app consent", "Microsoft Sentinel"),
            (alert.Id, alert.Name, alert.RuleName, alert.ProductName));
        Assert.Equal(alert.RuleName, alert.Kind);
        Assert.Equal("7a7a7a7a-1111-2222-3333-444444444444", Assert.Single(alert.AppIds));
        Assert.True(incident.AllAlertsListed);
        Assert.Equal((3, "Anomalous Token"), (Fixtures.Incident("merged").Alerts.Count, Fixtures.Incident("merged").Alerts[0].Kind));
    }

    private static IncidentContext Parse(string from, string to)
    {
        var json = Fixtures.Json("identity-high");
        Assert.Contains(from, json, StringComparison.Ordinal);
        Assert.True(SentinelIncidentParser.TryParse(json.Replace(from, to, StringComparison.Ordinal), out var incident, out _));
        return incident!;
    }

    private const string Id = "\"systemAlertId\": \"d0d0d0d0-0101-4000-8000-000000000101\",";

    [Fact]
    public void The_alerts_own_record_id_is_used_when_there_is_no_system_id() =>
        Assert.Equal("d0d0d0d0-0101-4000-8000-000000000101", Assert.Single(Parse(Id, "").Alerts).Id);

    [Theory]
    [InlineData(Id, "\"systemAlertId\": \"x' or 1==1\",")]
    [InlineData("\"alertDisplayName\": \"Impossible travel activity\"", "\"alertDisplayName\": \" \"")]
    public void An_alert_without_a_usable_id_or_name_is_dropped_and_reported(string from, string to)
    {
        var incident = Parse(from, to);
        Assert.Empty(incident.Alerts);
        Assert.False(incident.AllAlertsListed);
        Assert.Contains(incident.RejectedEntities, r => r.StartsWith("Alert:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("\"alertsCount\": 4", false)]
    [InlineData("\"alertsCount\": 0", true)]
    [InlineData("\"bookmarksCount\": 1", true)]
    public void Knows_when_alerts_are_missing_from_the_payload(string count, bool all) =>
        Assert.Equal(all, Parse("\"alertsCount\": 1", count).AllAlertsListed);
}
