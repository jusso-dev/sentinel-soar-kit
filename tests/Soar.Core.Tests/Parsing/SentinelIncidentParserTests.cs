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

    /// <summary>Defender for Office 365 can list a reported mail as the submission only.</summary>
    [Fact]
    public void A_reported_mail_counts_whether_it_is_listed_as_the_mail_or_as_the_submission()
    {
        var usual = Fixtures.Incident("phish-user-reported");
        var json = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json("phish-user-reported"))!;
        var entities = json["object"]!["properties"]!["relatedEntities"]!.AsArray();
        var mail = entities.First(e => (string?)e!["kind"] == "MailMessage")!;
        var submission = mail.DeepClone();
        submission["kind"] = "SubmissionMail";
        var had = submission["properties"]!.AsObject();
        had["sender"] = usual.MailMessages[0].Sender;
        had.Remove("p2Sender");
        had.Remove("p1Sender");
        had.Remove("threats");

        // Both: the fuller one wins, whichever comes first.
        entities.Insert(0, submission);
        Assert.True(SentinelIncidentParser.TryParse(json.ToJsonString(), out var both, out _));
        Assert.Equivalent(usual.MailMessages, both!.MailMessages, strict: true);

        entities.Remove(mail);
        Assert.True(SentinelIncidentParser.TryParse(json.ToJsonString(), out var only, out _));
        Assert.Equal(usual.MailMessages.Select(m => (m.NetworkMessageId, m.Recipient, m.Sender, m.Subject)), only!.MailMessages.Select(m => (m.NetworkMessageId, m.Recipient, m.Sender, m.Subject)));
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

    [Theory]
    [InlineData(null)]
    [InlineData(500)]
    public void More_than_500_alerts_sets_all_alerts_listed_to_false(int? reportedCount)
    {
        var alerts = new System.Text.Json.Nodes.JsonArray(Enumerable.Range(0, 501).Select(i => (System.Text.Json.Nodes.JsonNode)new System.Text.Json.Nodes.JsonObject
        {
            ["properties"] = new System.Text.Json.Nodes.JsonObject
            {
                ["systemAlertId"] = $"alert-{i}",
                ["alertDisplayName"] = $"Alert {i}",
            },
        }).ToArray());
        var additionalData = new System.Text.Json.Nodes.JsonObject();
        if (reportedCount is { } c)
        {
            additionalData["alertsCount"] = c;
        }

        var payload = new System.Text.Json.Nodes.JsonObject
        {
            ["object"] = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = Kit.IncidentArmId,
                ["properties"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["title"] = "Flood",
                    ["additionalData"] = additionalData,
                    ["alerts"] = alerts,
                },
            },
        };

        Assert.True(SentinelIncidentParser.TryParse(payload.ToJsonString(), out var incident, out _));
        Assert.Equal(500, incident!.Alerts.Count);
        Assert.False(incident.AllAlertsListed);
        Assert.True(incident.AlertCount > 500);
        Assert.Contains(incident.RejectedEntities, r => r.StartsWith("Alert: truncated", StringComparison.Ordinal));
    }

    [Fact]
    public void Rejected_alert_marks_all_alerts_listed_false_when_alerts_count_omitted()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Mixed alerts",
              "alerts": [
                { "properties": { "systemAlertId": "valid-1", "alertDisplayName": "Nessus scan from 10.0.0.1" } },
                { "properties": { "systemAlertId": "bad id!", "alertDisplayName": "Ransomware" } }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Single(incident!.Alerts);
        Assert.False(incident.AllAlertsListed);
        Assert.Equal(2, incident.AlertCount);
    }

    [Fact]
    public void Negative_alerts_count_and_non_positive_incident_numbers_are_ignored()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Bad numbers",
              "incidentNumber": -42,
              "additionalData": { "alertsCount": -1 },
              "alerts": []
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Null(incident!.IncidentNumber);
        Assert.Null(incident.AlertCount);
        Assert.False(incident.AllAlertsListed);

        Assert.True(SentinelIncidentParser.TryParse(payload.Replace("-42", "0", StringComparison.Ordinal), out var zero, out _));
        Assert.Null(zero!.IncidentNumber);
    }

    [Fact]
    public void Unbounded_arrays_are_capped_at_500_items()
    {
        var entities = new System.Text.Json.Nodes.JsonArray(Enumerable.Range(0, 520).Select(i => (System.Text.Json.Nodes.JsonNode)new System.Text.Json.Nodes.JsonObject
        {
            ["kind"] = "Ip",
            ["properties"] = new System.Text.Json.Nodes.JsonObject { ["address"] = $"198.51.{i / 256}.{i % 256}" },
        }).ToArray());
        var labels = new System.Text.Json.Nodes.JsonArray(Enumerable.Range(0, 600).Select(i => (System.Text.Json.Nodes.JsonNode)new System.Text.Json.Nodes.JsonObject
        {
            ["labelName"] = $"label-{i}",
        }).ToArray());
        var strings = new System.Text.Json.Nodes.JsonArray(Enumerable.Range(0, 600).Select(i => (System.Text.Json.Nodes.JsonNode)System.Text.Json.Nodes.JsonValue.Create($"item-{i}")!).ToArray());
        var payload = new System.Text.Json.Nodes.JsonObject
        {
            ["object"] = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = Kit.IncidentArmId,
                ["properties"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["title"] = "Capped",
                    ["labels"] = labels,
                    ["additionalData"] = new System.Text.Json.Nodes.JsonObject
                    {
                        ["alertProductNames"] = strings.DeepClone(),
                        ["tactics"] = strings.DeepClone(),
                    },
                    ["relatedEntities"] = entities,
                },
            },
        };

        Assert.True(SentinelIncidentParser.TryParse(payload.ToJsonString(), out var incident, out _));
        Assert.Equal(500, incident!.Indicators.Count);
        Assert.Equal(500, incident.Labels.Count);
        Assert.Equal(500, incident.ProductNames.Count);
        Assert.Equal(500, incident.Tactics.Count);
        Assert.Contains(incident.RejectedEntities, r => r.StartsWith("RelatedEntities: truncated", StringComparison.Ordinal));
    }

    [Fact]
    public void Truncation_never_splits_surrogate_pairs_in_title_or_subject()
    {
        var title = new string('a', 511) + "\U0001F6A8rest";
        var subject = new string('b', 255) + "\U0001F6A8rest";
        var payload = new System.Text.Json.Nodes.JsonObject
        {
            ["object"] = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = Kit.IncidentArmId,
                ["properties"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["title"] = title,
                    ["relatedEntities"] = new System.Text.Json.Nodes.JsonArray
                    {
                        new System.Text.Json.Nodes.JsonObject
                        {
                            ["kind"] = "MailMessage",
                            ["properties"] = new System.Text.Json.Nodes.JsonObject
                            {
                                ["networkMessageId"] = "73ca4154-58d8-43d0-a890-08dc18c52e6d",
                                ["recipient"] = "alice@contoso.com",
                                ["subject"] = subject,
                                ["deliveryAction"] = new string('c', 200),
                            },
                        },
                    },
                },
            },
        };

        Assert.True(SentinelIncidentParser.TryParse(payload.ToJsonString(), out var incident, out _));
        Assert.Equal(511, incident!.Title.Length);
        Assert.False(char.IsHighSurrogate(incident.Title[^1]));
        var mail = Assert.Single(incident.MailMessages);
        Assert.Equal(255, mail.Subject!.Length);
        Assert.False(char.IsHighSurrogate(mail.Subject[^1]));
        Assert.Equal(128, mail.DeliveryAction!.Length);
    }

    [Theory]
    [InlineData("ws-0042.corp.contoso.com", "corp.contoso.com", "ws-0042.corp.contoso.com")]
    [InlineData("ws-0042", "", "ws-0042")]
    [InlineData("ws-0042", "   ", "ws-0042")]
    [InlineData(" ws-0042. ", " .corp.contoso.com. ", "ws-0042.corp.contoso.com")]
    [InlineData("corp.contoso.com", "corp.contoso.com", "corp.contoso.com")]
    public void Host_fqdn_handles_already_qualified_names_and_whitespace(string hostName, string dnsDomain, string expected)
    {
        var payload = new System.Text.Json.Nodes.JsonObject
        {
            ["object"] = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = Kit.IncidentArmId,
                ["properties"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["title"] = "Host test",
                    ["relatedEntities"] = new System.Text.Json.Nodes.JsonArray
                    {
                        new System.Text.Json.Nodes.JsonObject
                        {
                            ["kind"] = "Host",
                            ["properties"] = new System.Text.Json.Nodes.JsonObject
                            {
                                ["hostName"] = hostName,
                                ["dnsDomain"] = dnsDomain,
                            },
                        },
                    },
                },
            },
        };

        Assert.True(SentinelIncidentParser.TryParse(payload.ToJsonString(), out var incident, out _));
        Assert.Equal(expected, Assert.Single(incident!.Hosts).HostName);
    }

    [Fact]
    public void Host_rejects_invalid_netbios_hyphens_and_falls_back_to_valid_machine_id()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Host edge",
              "relatedEntities": [
                { "kind": "Host", "properties": { "hostName": "---" } },
                { "kind": "Host", "properties": { "additionalData": { "MdatpDeviceId": "" }, "mdatpDeviceId": "{{Kit.Workstation}}", "hostName": "ws-01" } }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        var host = Assert.Single(incident!.Hosts);
        Assert.Equal((Kit.Workstation, "ws-01"), (host.MachineId, host.HostName));
        Assert.Single(incident.RejectedEntities);
    }

    [Fact]
    public void Account_and_host_deduplication_merges_partial_records_without_merging_distinct_ids()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Merge test",
              "relatedEntities": [
                { "kind": "Account", "properties": { "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Account", "properties": { "aadUserId": "{{Kit.AliceId.ToUpperInvariant()}}" } },
                { "kind": "Account", "properties": { "aadUserId": "{{Kit.AliceId}}", "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Account", "properties": { "aadUserId": "{{Kit.BobId}}", "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Host", "properties": { "hostName": "ws-0042", "dnsDomain": "corp.contoso.com" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.Workstation}}", "hostName": "ws-0042.corp.contoso.com" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.DomainController}}", "hostName": "ws-0042.corp.contoso.com" } }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Equal(2, incident!.Accounts.Count);
        Assert.Equal((Kit.AliceId, Kit.AliceUpn), (incident.Accounts[0].ObjectId, incident.Accounts[0].Upn));
        Assert.Equal((Kit.BobId, Kit.AliceUpn), (incident.Accounts[1].ObjectId, incident.Accounts[1].Upn));

        Assert.Equal(2, incident.Hosts.Count);
        Assert.Equal((Kit.Workstation, "ws-0042.corp.contoso.com"), (incident.Hosts[0].MachineId, incident.Hosts[0].HostName));
        Assert.Equal((Kit.DomainController, "ws-0042.corp.contoso.com"), (incident.Hosts[1].MachineId, incident.Hosts[1].HostName));
    }

    [Fact]
    public void Partial_name_only_entity_does_not_collapse_distinct_account_or_host_ids()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Distinct IDs with trailing partial",
              "relatedEntities": [
                { "kind": "Account", "properties": { "aadUserId": "{{Kit.AliceId}}", "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Account", "properties": { "aadUserId": "{{Kit.BobId}}", "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Account", "properties": { "accountName": "alice", "upnSuffix": "contoso.com" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.Workstation}}", "hostName": "ws-0042", "dnsDomain": "corp.contoso.com" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.DomainController}}", "hostName": "ws-0042", "dnsDomain": "corp.contoso.com" } },
                { "kind": "Host", "properties": { "hostName": "ws-0042", "dnsDomain": "corp.contoso.com" } }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Equal([Kit.AliceId, Kit.BobId], incident!.Accounts.Select(a => a.ObjectId));
        Assert.Equal([Kit.Workstation, Kit.DomainController], incident.Hosts.Select(h => h.MachineId));
    }

    [Fact]
    public void Account_upn_in_account_name_and_fallback_sender_and_app_id_work()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Fallback test",
              "relatedEntities": [
                { "kind": "Account", "properties": { "accountName": "alice@contoso.com" } },
                { "kind": "Account", "properties": { "accountName": "bob@contoso.com", "upnSuffix": "contoso.com" } },
                { "kind": "Account", "properties": { "accountName": "evil@other.example", "upnSuffix": "contoso.com" } },
                { "kind": "MailMessage", "properties": { "networkMessageId": "73ca4154-58d8-43d0-a890-08dc18c52e6d", "recipient": "alice@contoso.com", "p2Sender": "Billing <bad@evil.example>", "p1Sender": "bad@evil.example" } },
                { "kind": "CloudApplication", "properties": { "appId": "11161", "applicationId": "7a7a7a7a-1111-2222-3333-444444444444", "friendlyName": "App" } }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Equal([Kit.AliceUpn, Kit.BobUpn], incident!.Accounts.Select(a => a.Upn));
        Assert.Single(incident.RejectedEntities, r => r.StartsWith("Account:", StringComparison.Ordinal));
        Assert.Equal("bad@evil.example", Assert.Single(incident.MailMessages).Sender);
        Assert.Equal(("7a7a7a7a-1111-2222-3333-444444444444", "App"), (Assert.Single(incident.Applications).AppId, Assert.Single(incident.Applications).Name));
    }

    [Theory]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/../providers/Microsoft.OperationalInsights/workspaces/law-sec/providers/Microsoft.SecurityInsights/Incidents/1")]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/./providers/Microsoft.SecurityInsights/Incidents/1")]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/Incidents/..")]
    [InlineData("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/Incidents/bad.")]
    public void Arm_id_rejects_dot_segments_and_trailing_dots(string armId)
    {
        Assert.False(SentinelIncidentParser.IsIncidentArmId(armId));
    }

    [Fact]
    public void Try_parse_handles_null_input_without_throwing()
    {
        Assert.False(SentinelIncidentParser.TryParse((string)null!, out var context, out var error));
        Assert.Null(context);
        Assert.NotNull(error);
    }

    [Fact]
    public void Host_machine_id_only_bridge_merge_hashes_and_overlong_arm_ids()
    {
        var payload = $$"""
        {
          "object": {
            "id": "{{Kit.IncidentArmId}}",
            "properties": {
              "title": "Misc entities",
              "relatedEntities": [
                { "kind": "Host", "properties": { "hostName": "ws-bridge.corp.contoso.com" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.Workstation}}" } },
                { "kind": "Host", "properties": { "mdatpDeviceId": "{{Kit.Workstation}}", "hostName": "ws-bridge.corp.contoso.com" } },
                { "kind": "DnsResolution", "properties": { "domainName": "evil.example" } },
                { "kind": "FileHash", "properties": { "algorithm": "MD5", "hashValue": "B9D6869418B6BF9FAC4479DDF4DBBF23" } },
                { "kind": "FileHash", "properties": { "algorithm": "SHA512", "hashValue": "abcd" } },
                "not-an-object",
                { "kind": "Account" }
              ]
            }
          }
        }
        """;

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        var host = Assert.Single(incident!.Hosts);
        Assert.Equal((Kit.Workstation, "ws-bridge.corp.contoso.com"), (host.MachineId, host.HostName));
        Assert.Contains(incident.Indicators, i => i == new IndicatorEntity(IndicatorType.DomainName, "evil.example"));
        Assert.Contains(incident.Indicators, i => i == new IndicatorEntity(IndicatorType.FileMd5, "b9d6869418b6bf9fac4479ddf4dbbf23"));
        Assert.Contains(incident.RejectedEntities, r => r.Contains("unsupported algorithm", StringComparison.Ordinal));
        Assert.False(SentinelIncidentParser.IsIncidentArmId(Kit.IncidentArmId + new string('a', 500)));
        Assert.False(SentinelIncidentParser.IsWorkspaceResourceId(Kit.IncidentArmId[..120] + new string('a', 400)));
    }

    /// <summary>Half a surrogate pair is valid JSON but not valid text, and whoever sends a phish writes its subject.</summary>
    [Theory]
    [InlineData("Invoice \\ud83d due", "Invoice \uFFFD due")]
    [InlineData("\\uDE00\\ud83d\\ud83d\\ude00", "\uFFFD\uFFFD\ud83d\ude00")]
    [InlineData("caf\\u00e9 \\ud83d\\ude00", "caf\u00e9 \ud83d\ude00")]
    [InlineData("C:\\\\ud83d", "C:\\ud83d")]
    public void A_broken_character_in_a_title_doesnt_lose_the_incident(string written, string read)
    {
        var payload = new System.Text.RegularExpressions.Regex("\"title\"\\s*:\\s*\"[^\"]*\"")
            .Replace(Fixtures.Json("identity-high"), _ => $"\"title\": \"{written}\"", 1);

        Assert.True(SentinelIncidentParser.TryParse(payload, out var incident, out _));
        Assert.Equal(read, incident!.Title);
        Assert.NotEmpty(incident.Accounts);
    }
}
