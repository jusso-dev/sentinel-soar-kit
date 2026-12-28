using System.Text.Json.Nodes;
using Soar.Core.Abstractions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Enrichment;

public class EnrichmentServiceTests
{
    private readonly Kit _kit = new();

    private Task<IncidentContext> Enrich(string fixture, string playbook) =>
        _kit.Enrichment.EnrichAsync(Fixtures.Incident(fixture), playbook, default);

    [Fact]
    public async Task Users_devices_and_ti_are_enriched_for_notify()
    {
        _kit.Directory.AddRole(Kit.AliceId, Options.DefaultProtectedRoles.UserAdministrator);
        _kit.Profiles.Risk[Kit.AliceId] = "high";
        _kit.ThreatIntel.Known.Add("203.0.113.50");

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        var user = Assert.Single(incident.Enrichment!.Users);
        Assert.Equal(("high", "Finance"), (user.RiskLevel, user.Department));
        Assert.Equal(["User Administrator"], user.DirectoryRoles);
        Assert.True(Assert.Single(incident.Indicators).ThreatIntelMatch);
        Assert.Equal(_kit.Time.GetUtcNow(), incident.Enrichment.EnrichedAt);
        Assert.Contains("users", incident.Enrichment.Sources);
    }

    [Theory]
    [InlineData(PlaybookTypes.RespondDevice, true)]
    [InlineData(PlaybookTypes.Notify, false)]
    public async Task Devices_are_looked_up_for_the_vpn_warning_without_the_enrichment_comment(string playbook, bool looked)
    {
        _kit.Config.QuickWins[QuickWins.EnrichmentComment] = false;
        _kit.Config.Enrichment.VpnRanges = ["10.8.0.0/16"];
        Assert.Equal(looked, (await Enrich("device-malware", playbook)).Enrichment!.Sources.Contains("devices"));
    }

    private const string EicarHash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    [Fact]
    public async Task Whoever_decides_on_a_device_sees_how_far_the_file_has_spread()
    {
        _kit.Hunting.Respond = q => q.Contains("DeviceFileEvents", StringComparison.Ordinal)
            ? [new JsonObject { ["Hash"] = EicarHash, ["Devices"] = 7, ["DeviceNames"] = new JsonArray("ws-1", "ws-2", "ws-3", "ws-4", "ws-5", "ws-6"), ["FirstSeen"] = "2026-11-16T22:10:00Z" }]
            : [];

        var incident = await Enrich("device-malware", PlaybookTypes.RespondDevice);

        Assert.Contains("files", incident.Enrichment!.Sources);
        var file = Assert.Single(incident.Enrichment.Files);
        Assert.Equal((EicarHash, 7), (file.Hash, file.Devices));
        const string line = "File 275a021bbfb6…: on 7 devices (ws-1, ws-2, ws-3, ws-4, ws-5, …), first seen 2026-11-16 22:10 UTC";
        var step = new Soar.Core.Decisions.PlannedStep(ActionNames.IsolateDevice, TargetKind.Device, incident.Hosts[0].MachineId!, ActionMode.RequiresApproval, "r");
        var card = Soar.Core.Cards.SoarCards.Approval(new("i", incident.IncidentArmId, incident.Title, incident.Severity, [step], [], TimeSpan.FromMinutes(30), "c") { Incident = incident });
        Assert.Contains(line, System.Text.RegularExpressions.Regex.Unescape(card.ToJsonString()), StringComparison.Ordinal);
        Assert.Contains(line, System.Net.WebUtility.HtmlDecode(Soar.Core.Reporting.IncidentCommentBuilder.Build(incident, new("p", [], []), SoarMode.Enforce, [], "c")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_file_without_events_is_reported_as_that()
    {
        var file = Assert.Single((await Enrich("device-malware", PlaybookTypes.RespondDevice)).Enrichment!.Files);
        Assert.Equal((EicarHash, 0), (file.Hash, file.Devices));
    }

    [Theory]
    [InlineData("device-malware", 1)]
    [InlineData("identity-high", 2)]
    public async Task Files_are_only_looked_up_with_plan_2_and_a_file_on_the_incident(string fixture, int plan)
    {
        _kit.Config.Licences.DefenderForEndpointPlan = plan;
        var incident = await Enrich(fixture, PlaybookTypes.Notify);
        Assert.DoesNotContain("files", incident.Enrichment!.Sources);
        Assert.DoesNotContain(_kit.Hunting.Queries, q => q.Query.Contains("DeviceFileEvents", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_failing_source_adds_a_note_and_never_blocks()
    {
        _kit.Profiles.ThrowOnRisk = new HttpRequestException("Graph down");
        _kit.SentinelLogs.Throw = new InvalidOperationException("LA down");

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        Assert.Contains(incident.Enrichment!.Notes, n => n.Contains("users unavailable", StringComparison.Ordinal));
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("related incidents unavailable", StringComparison.Ordinal));
        Assert.Contains("threat intel", incident.Enrichment.Sources);
    }

    [Fact]
    public async Task Cancellation_is_not_swallowed()
    {
        _kit.Profiles.ThrowOnRisk = new OperationCanceledException();
        await Assert.ThrowsAsync<OperationCanceledException>(() => Enrich("identity-high", PlaybookTypes.Notify));
    }

    [Fact]
    public async Task Enrichment_comment_toggle_turns_off_optional_sources()
    {
        _kit.Config.QuickWins[QuickWins.EnrichmentComment] = false;
        _kit.Config.QuickWins[QuickWins.NoiseReduction] = false;

        var incident = await Enrich("device-malware", PlaybookTypes.Notify);

        Assert.Empty(incident.Enrichment!.Devices);
        Assert.Empty(_kit.Hunting.Queries);
        Assert.Empty(_kit.SentinelLogs.Queries);
    }

    [Fact]
    public async Task Sign_ins_use_the_configured_table_and_map_rows()
    {
        _kit.Config.Enrichment.SignInTable = "AADSignInEventsBeta";
        _kit.Hunting.Respond = q => q.Contains("AADSignInEventsBeta", StringComparison.Ordinal)
            ? [new JsonObject { ["upn"] = Kit.AliceUpn, ["SignIns"] = 12, ["Failures"] = 3, ["Countries"] = "[\"AU\",\"NG\"]", ["IpAddresses"] = new JsonArray("203.0.113.50"), ["Applications"] = "[]", ["LastSignIn"] = "2026-11-17T00:30:00Z" }]
            : [];

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        var s = Assert.Single(incident.Enrichment!.SignIns);
        Assert.Equal((12, 3), (s.SignIns, s.Failures));
        Assert.Equal(["AU", "NG"], s.Countries);
        Assert.Equal(["203.0.113.50"], s.IpAddresses);
    }

    private static string Comment(IncidentContext incident) =>
        System.Net.WebUtility.HtmlDecode(Soar.Core.Reporting.IncidentCommentBuilder.Build(incident, new("p", [], []), SoarMode.Enforce, [], "c"));

    [Fact]
    public async Task Cards_and_comments_say_why_a_user_is_at_risk()
    {
        _kit.Profiles.Risk[Kit.AliceId] = "high";
        _kit.Profiles.Detections[Kit.AliceId] =
        [
            new("anonymizedIPAddress", "medium", "atRisk", new DateTimeOffset(2026, 11, 17, 0, 30, 0, TimeSpan.Zero), "Lagos, NG", "203.0.113.50"),
            new("leakedCredentials", "high", "remediated", null, null, null),
            new("unknown", "hidden", null, null, null, null),
            new("newCountry", "low", "atRisk", null, null, null),
        ];

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        Assert.Equal((Kit.AliceId, _kit.Time.GetUtcNow().AddDays(-30)), Assert.Single(_kit.Profiles.DetectionReads));
        const string first = $"Risk detections for {Kit.AliceUpn}: anonymized IP address (medium, 2026-11-17 00:30 UTC, Lagos, NG, 203.0.113.50); leaked credentials (high, remediated); unknown";
        var step = new Soar.Core.Decisions.PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r");
        var card = Soar.Core.Cards.SoarCards.Approval(new("i", incident.IncidentArmId, incident.Title, incident.Severity, [step], [], TimeSpan.FromMinutes(30), "c") { Incident = incident });
        Assert.Contains(first + "; and more", System.Text.RegularExpressions.Regex.Unescape(card.ToJsonString()), StringComparison.Ordinal);
        Assert.Contains(first + "; new country (low)", Comment(incident), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_missing_risk_detection_permission_costs_a_note_and_nothing_else()
    {
        _kit.Profiles.Risk[Kit.AliceId] = "high";
        _kit.Profiles.ThrowOnDetections = new HttpRequestException("403");

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        var user = Assert.Single(incident.Enrichment!.Users);
        Assert.Equal(("high", "Finance"), (user.RiskLevel, user.Department));
        Assert.Empty(user.RiskDetections);
        Assert.DoesNotContain("Risk detections for", Comment(incident), StringComparison.Ordinal);
        Assert.Contains("users", incident.Enrichment.Sources);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("IdentityRiskEvent.Read.All", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Risk_level_is_skipped_without_entra_p2()
    {
        _kit.Config.Licences.EntraIdP2 = false;
        var incident = await Enrich("identity-high", PlaybookTypes.Notify);
        Assert.Empty(_kit.Profiles.DetectionReads);
        Assert.Null(Assert.Single(incident.Enrichment!.Users).RiskLevel);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("Entra ID P2", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Related_incidents_are_mapped()
    {
        _kit.SentinelLogs.Respond = _ =>
        [
            new JsonObject
            {
                ["IncidentName"] = "abc", ["IncidentNumber"] = 99, ["Title"] = "Impossible travel activity", ["Severity"] = "High",
                ["Status"] = "Closed", ["CreatedTime"] = "2026-11-16T22:00:00Z", ["SameAlerts"] = true, ["SharedEntities"] = "[\"alice@contoso.com\"]",
            },
        ];

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        var r = Assert.Single(incident.Enrichment!.RelatedIncidents);
        Assert.Equal((99, true), (r.IncidentNumber, r.SameAlerts));
        Assert.Contains(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("""["impossible travel activity"]""")), Assert.Single(_kit.SentinelLogs.Queries).Query, StringComparison.Ordinal);
        Assert.Equal(["alice@contoso.com"], r.SharedEntities);
    }

    /// <summary>The real Log Analytics client gives datetimes as DateTimeOffset values, not strings.</summary>
    [Fact]
    public async Task Related_incident_dates_from_log_analytics_values_are_read()
    {
        var created = new DateTimeOffset(2026, 11, 17, 23, 13, 41, TimeSpan.Zero);
        _kit.SentinelLogs.Respond = _ =>
        [
            new JsonObject
            {
                ["IncidentName"] = "abc", ["IncidentNumber"] = 3, ["Title"] = "t", ["Severity"] = "High", ["Status"] = "New",
                ["CreatedTime"] = JsonValue.Create(created), ["SameAlerts"] = false, ["SharedEntities"] = "[\"alice@contoso.com\"]",
            },
        ];

        var incident = await Enrich("identity-high", PlaybookTypes.Notify);

        Assert.Equal(created, Assert.Single(incident.Enrichment!.RelatedIncidents).CreatedTime);
    }

    [Fact]
    public async Task Protected_accounts_are_recorded_for_notify()
    {
        var incident = await Enrich("breakglass", PlaybookTypes.Notify);
        Assert.Contains(incident.Enrichment!.ProtectedAccounts, a => a.Contains("protected", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Sign_ins_respect_configured_max_entities()
    {
        _kit.Config.Enrichment.MaxEntities = 2;
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [new("u1@contoso.com", null), new("u2@contoso.com", null), new("u3@contoso.com", null)],
        };
        await _kit.Enrichment.EnrichAsync(incident, PlaybookTypes.Notify, default);

        var query = Assert.Single(_kit.Hunting.Queries).Query;
        var b64 = query.Split('"')[1];
        var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        Assert.Contains("u1@contoso.com", decoded, StringComparison.Ordinal);
        Assert.Contains("u2@contoso.com", decoded, StringComparison.Ordinal);
        Assert.DoesNotContain("u3@contoso.com", decoded, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Inbox_rules_use_enriched_upn_domain_when_account_only_has_object_id()
    {
        _kit.Config.QuickWins[QuickWins.InboxRules] = true;
        _kit.MailboxRules.Rules[Kit.AliceId] = [FakeMailboxRules.Rule("r1", "Colleague", forwardTo: ["colleague@contoso.com"])];
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [new(null, Kit.AliceId)],
        };

        var enriched = await _kit.Enrichment.EnrichAsync(incident, PlaybookTypes.RespondInboxRule, default);
        var finding = Assert.Single(enriched.Enrichment!.InboxRules);
        Assert.False(finding.Suspicious);
    }

    [Fact]
    public async Task Threat_intel_sender_extraction_skips_empty_domains_and_uses_last_at()
    {
        _kit.ThreatIntel.Known.Add("evil.example");
        var incident = Fixtures.Incident("phish-malicious") with
        {
            Indicators = [],
            MailMessages =
            [
                new("73ca4154-58d8-43d0-a890-08dc18c52e6d", "alice@contoso.com", "\"a@b\"@evil.example", "Subj", [], "Delivered"),
                new("11112222-58d8-43d0-a890-08dc18c52e6d", "bob@contoso.com", "dangling@", "Subj", [], "Delivered"),
            ],
        };

        var enriched = await _kit.Enrichment.EnrichAsync(incident, PlaybookTypes.Notify, default);
        Assert.Contains("evil.example", enriched.Enrichment!.ThreatIntelMatches);
        Assert.DoesNotContain("", enriched.Enrichment.ThreatIntelMatches);
    }
}

public class EmailEnrichmentTests
{
    private readonly Kit _kit = new();
    private const string Reported = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
    private const string NearCopy = "11112222-58d8-43d0-a890-08dc18c52e6d";

    private void Script(bool passAuth = true, bool clicks = true)
    {
        _kit.Hunting.Respond = q =>
        {
            if (q.Contains("union", StringComparison.Ordinal))
            {
                return [new JsonObject { ["Kind"] = "domain", ["Value"] = "evil-invoices.example" }, new JsonObject { ["Kind"] = "sha256", ["Value"] = "zz" }];
            }

            if (q.Contains("EmailEvents", StringComparison.Ordinal))
            {
                return
                [
                    Copy(Reported, "hannah.jarvis@contoso.com", false, passAuth),
                    Copy(NearCopy, "carol@contoso.com", true, passAuth),
                    Copy("not-a-guid", "x@contoso.com", true, passAuth),
                ];
            }

            return clicks && q.Contains("UrlClickEvents", StringComparison.Ordinal)
                ? [new JsonObject { ["AccountUpn"] = "carol@contoso.com", ["Url"] = "https://evil-invoices.example/pay", ["ActionType"] = "ClickAllowed", ["ThreatTypes"] = "Phish", ["Timestamp"] = "2026-11-17T00:10:00Z", ["NetworkMessageId"] = NearCopy }]
                : [];
        };
    }

    private static JsonObject Copy(string id, string recipient, bool near, bool pass) => new()
    {
        ["NetworkMessageId"] = id, ["RecipientEmailAddress"] = recipient, ["SenderFromAddress"] = "billing@evil-invoices.example",
        ["Subject"] = "Overdue invoice", ["ThreatTypes"] = "", ["LatestDeliveryLocation"] = "Inbox/folder",
        ["Spf"] = pass ? "pass" : "fail", ["Dkim"] = "pass", ["Dmarc"] = pass ? "pass" : "fail", ["CompAuth"] = pass ? "pass" : "fail",
        ["IsNearCopy"] = near ? "true" : "false",
    };

    [Fact]
    public async Task Copies_and_clicks_are_found_and_invalid_rows_dropped()
    {
        Script();
        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        var email = incident.Enrichment!.Email!;
        Assert.Equal([Reported, NearCopy], email.Copies.Select(c => c.NetworkMessageId));
        Assert.True(email.Copies[1].IsNearCopy);
        Assert.True(email.ClicksChecked);
        Assert.True(Assert.Single(email.Clicks).Reached);
        Assert.Equal((0, 1), (email.UnattributedClicks, email.UnreadCopies));
        Assert.Contains(incident.Enrichment.Notes, n => n.StartsWith("1 email(s) had a recipient or message ID", StringComparison.Ordinal));

        var copyQuery = _kit.Hunting.Queries.Single(q => q.Query.Contains("EmailEvents\n", StringComparison.Ordinal) || q.Query.Contains("\nEmailEvents", StringComparison.Ordinal)).Query;
        Assert.Contains("EmailPostDeliveryEvents", copyQuery, StringComparison.Ordinal);
        Assert.DoesNotContain("evil-invoices", copyQuery, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Truncation_flag_is_preserved_even_when_an_invalid_row_is_dropped()
    {
        _kit.Config.Phishing.MaxCopies = 2;
        Script(); // Returns 3 raw rows (2 valid + 1 invalid), matching MaxCopies + 1.

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.True(incident.Enrichment!.Email!.CopiesTruncated);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("More than 2 copies", StringComparison.Ordinal));
    }

    private void Artefacts(params (string Kind, string Value)[] artefacts)
    {
        Script();
        var rows = _kit.Hunting.Respond;
        _kit.Hunting.Respond = q => q.Contains("union", StringComparison.Ordinal)
            ? [.. artefacts.Select(a => new JsonObject { ["Kind"] = a.Kind, ["Value"] = a.Value })]
            : rows(q);
    }

    [Theory]
    [InlineData("203.0.113.66")]
    [InlineData("2001:db8::66")]
    public async Task The_sender_address_is_checked_against_threat_intel(string address)
    {
        Artefacts(("ip", address), ("ip", "not an address"));
        _kit.ThreatIntel.Known.Add(address);

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.Contains(address, incident.Enrichment!.ThreatIntelMatches);
    }

    [Theory]
    [InlineData("185.1.2.3")]
    [InlineData("2001:db8::9")]
    [InlineData("odd_name.evil.example")]
    public async Task A_link_to_something_other_than_a_plain_domain_is_still_checked(string host)
    {
        Artefacts(("domain", host));
        _kit.ThreatIntel.Known.Add(host);
        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.Contains(host, incident.Enrichment!.ThreatIntelMatches);
    }

    [Theory]
    [InlineData("https://contoso.com/sites/x/invoice.aspx?id=1", "https://contoso.com/sites/x/invoice.aspx?id=1")]
    [InlineData("https://files.example/pay/", "https://files.example/pay")]
    public async Task One_bad_page_is_found_on_a_host_that_isnt_bad(string link, string known)
    {
        // The first is on the client's own domain, which is on the allowlist.
        Artefacts(("domain", new Uri(link).Host), ("url", link), ("url", "mailto:someone@files.example"));
        _kit.ThreatIntel.Known.Add(known);
        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.Equal([known], incident.Enrichment!.ThreatIntelMatches);
        Assert.False(incident.Enrichment.Email!.ArtefactsTruncated);
    }

    [Theory]
    [InlineData("unlisted", "links", "has links but hasn't said what they all are")]
    [InlineData("unlisted", "attachments", "has attachments but hasn't said what they all are")]
    [InlineData("sha256", "zz", "1 link(s), attachment(s) or sender address(es)")]
    [InlineData("ip", "somewhere", "1 link(s), attachment(s) or sender address(es)")]
    [InlineData("domain", " ", "1 link(s), attachment(s) or sender address(es)")]
    [InlineData("new kind", "x", "1 link(s), attachment(s) or sender address(es)")]
    public async Task What_couldnt_be_checked_is_noted_and_counts(string kind, string value, string note)
    {
        Artefacts(("domain", "files.example"), (kind, value));
        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.True(incident.Enrichment!.Email!.ArtefactsTruncated);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains(note, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Failing_to_find_who_opened_it_keeps_the_copies_and_clicks()
    {
        Artefacts(("sha256", BadFile), ("flagged", BadFile));
        var rows = _kit.Hunting.Respond;
        _kit.Hunting.Respond = q => q.Contains("DeviceProcessEvents", StringComparison.Ordinal) ? throw new HttpRequestException("throttled") : rows(q);

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.Equal((2, 1, 1), (incident.Enrichment!.Email!.Copies.Count, incident.Enrichment.Email.Clicks.Count, incident.Enrichment.Email.FlaggedAttachments));
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("couldn't be checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_flagged_attachment_without_a_hash_still_counts()
    {
        var email = await WithAttachments(("flagged", "no hash"));
        Assert.Equal((1, 0), (email.FlaggedAttachments, email.Opened.Count));
    }

    [Fact]
    public async Task A_bad_link_hidden_among_many_is_still_checked()
    {
        Artefacts([.. Enumerable.Range(0, 60).Select(i => ("domain", $"padding-{i}.example")), ("domain", "evil.example")]);
        _kit.ThreatIntel.Known.Add("evil.example");

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        Assert.Contains("evil.example", incident.Enrichment!.ThreatIntelMatches);
        Assert.False(incident.Enrichment.Email!.ArtefactsTruncated);
    }

    private const string BadFile = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    private const string Logo = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private async Task<EmailEnrichment> WithAttachments(params (string Kind, string Value)[] artefacts)
    {
        Artefacts(artefacts);
        var rows = _kit.Hunting.Respond;
        _kit.Hunting.Respond = q => q.Contains("DeviceProcessEvents", StringComparison.Ordinal)
            ?
            [
                new JsonObject { ["Upn"] = "carol@contoso.com", ["DeviceName"] = "ws-7", ["Timestamp"] = "2026-11-17T00:20:00Z" },
                new JsonObject { ["Upn"] = "", ["DeviceName"] = "ws-9", ["Timestamp"] = "2026-11-17T00:25:00Z" },
            ]
            : rows(q);
        return (await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default)).Enrichment!.Email!;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Who_opened_an_attachment_is_read_when_defender_or_threat_intel_flagged_it(bool byDefender)
    {
        if (!byDefender)
        {
            _kit.ThreatIntel.Known.Add(BadFile);
        }

        var email = await WithAttachments(byDefender ? [("sha256", BadFile), ("flagged", BadFile)] : [("sha256", BadFile)]);
        Assert.Equal(1, email.FlaggedAttachments);
        Assert.Equal([("carol@contoso.com", "ws-7"), (null, "ws-9")], email.Opened.Select(o => (o.UserPrincipalName, o.DeviceName)));
    }

    [Fact]
    public async Task An_attachment_nobody_flagged_is_not_followed_up()
    {
        // A logo in a signature is an attachment too, and everyone who opened the mail has it.
        var email = await WithAttachments(("sha256", Logo));
        Assert.Equal(0, email.FlaggedAttachments);
        Assert.Empty(email.Opened);
        Assert.DoesNotContain(_kit.Hunting.Queries, q => q.Query.Contains("DeviceProcessEvents", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_endpoint_plan_2_it_says_opens_were_not_checked()
    {
        _kit.Config.Licences.DefenderForEndpointPlan = 1;
        var email = await WithAttachments(("sha256", BadFile), ("flagged", BadFile));
        Assert.Equal((1, 0), (email.FlaggedAttachments, email.Opened.Count));
        Assert.DoesNotContain(_kit.Hunting.Queries, q => q.Query.Contains("DeviceProcessEvents", StringComparison.Ordinal));
    }

    [Fact]
    public async Task More_links_than_can_be_read_are_noted()
    {
        Artefacts([.. Enumerable.Range(0, Soar.Core.Queries.HuntingQueries.MaxArtefacts + 1).Select(i => ("domain", $"padding-{i}.example"))]);
        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);
        Assert.True(incident.Enrichment!.Email!.ArtefactsTruncated);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("weren't all checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_click_that_does_not_say_who_clicked_is_counted_and_noted()
    {
        Script();
        var rows = _kit.Hunting.Respond;
        _kit.Hunting.Respond = q => q.Contains("UrlClickEvents", StringComparison.Ordinal)
            ? [new JsonObject { ["AccountUpn"] = "", ["Url"] = "https://evil-invoices.example/pay", ["ActionType"] = "ClickAllowed", ["NetworkMessageId"] = Reported }]
            : rows(q);

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        var email = incident.Enrichment!.Email!;
        Assert.True(email.ClicksChecked);
        Assert.Empty(email.Clicks);
        Assert.Equal(1, email.UnattributedClicks);
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("didn't say who clicked", StringComparison.Ordinal));
    }

    /// <summary>"Continue anyway" on the Safe Links warning: the click was blocked, and then it wasn't.</summary>
    [Fact]
    public async Task Someone_who_went_past_the_warning_is_followed_up()
    {
        Script();
        var rows = _kit.Hunting.Respond;
        _kit.Hunting.Respond = q => q.Contains("UrlClickEvents", StringComparison.Ordinal) ? [Click("dan@contoso.com", "no"), Click("carol@contoso.com", "yes")] : rows(q);

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        Assert.Equal(["carol@contoso.com"], incident.Enrichment!.Email!.Clicks.Where(c => c.Reached).Select(c => c.UserPrincipalName));
        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondEmail);
        Assert.Equal(["carol@contoso.com"], plan.Steps.Where(s => s.ActionName == ActionNames.RevokeSessions).Select(s => s.TargetId));
        Assert.Contains("carol@contoso.com reached https://evil-invoices.example/pay (went past the warning,",
            System.Net.WebUtility.HtmlDecode(Soar.Core.Reporting.IncidentCommentBuilder.Build(incident, plan, SoarMode.Enforce, [], "c")), StringComparison.Ordinal);
    }

    private static JsonObject Click(string upn, string clickedThrough) => new()
    {
        ["AccountUpn"] = upn, ["Url"] = "https://evil-invoices.example/pay", ["ActionType"] = "ClickBlocked", ["ClickedThrough"] = clickedThrough,
        ["ThreatTypes"] = "Phish", ["Timestamp"] = "2026-11-17T00:10:00Z", ["NetworkMessageId"] = Reported,
    };

    [Fact]
    public async Task Clicks_are_looked_up_for_every_copy_and_too_many_are_said_to_be()
    {
        _kit.Config.Phishing.MaxCopies = 1000;
        Script();
        var rows = _kit.Hunting.Respond;
        var copies = Enumerable.Range(0, 450).Select(i => Copy($"11112222-58d8-43d0-a890-{i:D12}", $"user{i}@contoso.com", false, true)).ToList();
        var perQuery = 1;
        _kit.Hunting.Respond = q => q.Contains("UrlClickEvents", StringComparison.Ordinal) ? [.. Enumerable.Range(0, perQuery).Select(i => Click($"user{i}@contoso.com", "no"))]
            : q.Contains("EmailPostDeliveryEvents", StringComparison.Ordinal) ? copies : rows(q);

        var some = (await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default)).Enrichment!;
        var queries = _kit.Hunting.Queries.Where(q => q.Query.Contains("UrlClickEvents", StringComparison.Ordinal)).Select(q => q.Query).ToList();
        // 451 messages, 200 to a query. The IDs are encoded in it, so different text means different messages.
        Assert.Equal((3, 3), (queries.Count, queries.Distinct(StringComparer.Ordinal).Count()));
        Assert.True(some.Email!.ClicksComplete);

        perQuery = Soar.Core.Queries.HuntingQueries.MaxPeople + 1;
        var many = (await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default)).Enrichment!;
        Assert.False(many.Email!.ClicksComplete);
        Assert.Contains(many.Notes, n => n.StartsWith("There were more than 1000 clicks", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Malformed_url_indicator_does_not_crash_email_enrichment()
    {
        Script();
        var incident = Fixtures.Incident("phish-malicious") with
        {
            Indicators = [new(IndicatorType.Url, "not a valid url")],
        };

        var enriched = await _kit.Enrichment.EnrichAsync(incident, PlaybookTypes.RespondEmail, default);
        Assert.NotNull(enriched.Enrichment!.Email);
    }

    [Fact]
    public async Task Click_follow_up_is_skipped_without_mdo_plan_2()
    {
        Script();
        _kit.Config.Licences.DefenderForOffice365Plan = 1;

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        Assert.False(incident.Enrichment!.Email!.ClicksChecked);
        Assert.DoesNotContain(_kit.Hunting.Queries, q => q.Query.Contains("UrlClickEvents", StringComparison.Ordinal));
        Assert.Contains(incident.Enrichment.Notes, n => n.Contains("Plan 2", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("pass", "pass", "pass", "pass", true)]
    [InlineData("pass", "none", "pass", null, true)]
    [InlineData("none", "none", "none", "pass", true)]
    [InlineData("none", "none", "none", null, false)]
    [InlineData("neutral", "none", "none", null, false)]
    [InlineData("bestguesspass", "none", "none", null, false)]
    [InlineData("pass", "pass", "pass", "none", false)]
    [InlineData("pass", "pass", "pass", "softpass", false)]
    [InlineData("pass", "pass", "fail", "pass", false)]
    [InlineData("softfail", "pass", "pass", "pass", false)]
    [InlineData("pass", "pass", "pass", "fail", false)]
    [InlineData(null, null, null, null, false)]
    public void Authentication_passed(string? spf, string? dkim, string? dmarc, string? comp, bool expected) =>
        Assert.Equal(expected, new EmailAuthResult(spf, dkim, dmarc, comp).Passed);

    [Theory]
    [InlineData("ClickAllowed", true)]
    [InlineData("ClickedThrough", true)]
    [InlineData("UrlScanInProgress", true)]
    [InlineData("ClickBlocked", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Url_click_reached(string? actionType, bool expected) =>
        Assert.Equal(expected, new UrlClick("alice@contoso.com", "https://evil.example", actionType!, [], DateTimeOffset.UtcNow, null).Reached);

    [Fact]
    public async Task Email_enrichment_clamps_non_positive_max_copies()
    {
        _kit.Config.Phishing.MaxCopies = 0;
        Script();

        var incident = await _kit.Enrichment.EnrichAsync(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, default);

        Assert.True(incident.Enrichment!.Email!.CopiesTruncated);
        Assert.Single(incident.Enrichment.Email.Copies);
    }
}

public class InboxRuleAssessmentTests
{
    private static InboxRuleFinding Assess(InboxRule rule, string? folder = null) =>
        InboxRuleEnrichmentSource.Assess(Kit.AliceId, rule, folder, "contoso.com", ["partner.example"]);

    [Fact]
    public void External_forward_is_suspicious() =>
        Assert.True(Assess(FakeMailboxRules.Rule("1", "x", forwardTo: ["collector@evil.example"])).Suspicious);

    [Theory]
    [InlineData("colleague@contoso.com")]
    [InlineData("colleague@contoso.com.")]
    [InlineData("ops@partner.example")]
    [InlineData("ops@eu.partner.example")]
    public void Internal_or_allowlisted_forward_is_fine(string address) =>
        Assert.False(Assess(FakeMailboxRules.Rule("1", "x", forwardTo: [address])).Suspicious);

    [Fact]
    public void Redirect_to_external_is_suspicious() =>
        Assert.True(Assess(FakeMailboxRules.Rule("1", "x", redirectTo: ["a@evil.example"])).Suspicious);

    [Fact]
    public void Delete_with_bec_keywords_is_suspicious()
    {
        var finding = Assess(FakeMailboxRules.Rule("1", ".", delete: true, subjectContains: ["Invoice"]));
        Assert.True(finding.Suspicious);
        Assert.Contains("invoice", string.Join(" ", finding.Reasons), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Move_to_rss_with_keywords_is_suspicious() =>
        Assert.True(Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f1", subjectContains: ["hacked"]), "RSS Feeds").Suspicious);

    [Fact]
    public void Move_everything_to_archive_and_mark_read_is_suspicious() =>
        Assert.True(Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f1", markAsRead: true), "Archive").Suspicious);

    /// <summary>Hiding one supplier's replies takes no keyword, only their address and a folder nobody opens.</summary>
    [Theory]
    [InlineData("RSS Feeds", true)]
    [InlineData("RSS Subscriptions", true)]
    [InlineData("RSS-Feeds", true)]
    [InlineData("Flux RSS", true)]
    [InlineData("Conversation History", true)]
    [InlineData("Archive", false)]
    [InlineData("Suppliers", false)]
    [InlineData("Embarrssing", false)]
    [InlineData(null, false)]
    public void Moving_a_senders_mail_where_nobody_looks_is_suspicious(string? folder, bool suspicious)
    {
        var finding = Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f1") with { FromAddresses = ["accounts@supplier.example"], SenderContains = ["bank"] }, folder);

        Assert.Equal(suspicious, finding.Suspicious);
        Assert.Equal(suspicious ? [$"moves messages to {folder}, where they're unlikely to be seen"] : [], finding.Reasons);
        Assert.EndsWith("mail from accounts@supplier.example, bank", finding.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void A_hidden_folder_is_one_reason_and_not_two()
    {
        Assert.Contains("invoice", Assert.Single(Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f1", subjectContains: ["invoice"]), "RSS Feeds").Reasons), StringComparison.Ordinal);
        Assert.Equal(2, Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f1", forwardTo: ["x@evil.example"]) with { SenderContains = ["bank"] }, "RSS Feeds").Reasons.Count);
    }

    [Fact]
    public void Ordinary_filing_rule_is_fine() =>
        Assert.False(Assess(FakeMailboxRules.Rule("1", "Newsletters", moveTo: "f1", subjectContains: ["newsletter"]), "Newsletters").Suspicious);

    [Fact]
    public void Blank_forward_address_and_null_keywords_are_ignored_safely()
    {
        var rule = new InboxRule("1", "Weird", true, ["", "   "], [], ["external@evil.example"], false, false, false, null, [null!, ""], [], [], [], []);
        var finding = Assess(rule);
        Assert.True(finding.Suspicious);
        Assert.Single(finding.Reasons);
        Assert.Contains("forwards as attachment", finding.Reasons[0], StringComparison.Ordinal);

        // Non-email raw address without '@' is still treated cautiously as external.
        Assert.True(Assess(FakeMailboxRules.Rule("2", "X500", forwardTo: ["raw-target"])).Suspicious);
    }

    /// <summary>Graph can't always name a folder, and a hidden one is where these rules put things.</summary>
    [Fact]
    public void A_folder_that_cant_be_named_isnt_taken_for_a_harmless_one()
    {
        var finding = Assess(FakeMailboxRules.Rule("1", ".", moveTo: "f-hidden", subjectContains: ["invoice"]), null);
        Assert.Equal(["moves to a folder that can't be named messages containing invoice"], finding.Reasons);
        Assert.Contains("move to a folder that can't be named", finding.Summary, StringComparison.Ordinal);
        Assert.False(Assess(FakeMailboxRules.Rule("2", "Newsletters", moveTo: "f1", subjectContains: ["newsletter"]), null).Suspicious);
        Assert.False(Assess(FakeMailboxRules.Rule("3", "Flag", subjectContains: ["invoice"]), null).Suspicious);
    }

    [Fact]
    public async Task Inbox_rule_enrichment_resolves_and_caches_folder_names_and_notes_over_50_accounts()
    {
        var kit = new Kit();
        kit.MailboxRules.Folders["f-rss"] = "RSS Feeds";
        kit.MailboxRules.Rules[Kit.AliceId] =
        [
            FakeMailboxRules.Rule("r1", "Hide1", moveTo: "f-rss", subjectContains: ["invoice"]),
            FakeMailboxRules.Rule("r2", "Hide2", moveTo: "f-rss", subjectContains: ["payroll"]),
        ];
        var accounts = new List<AccountEntity> { new(Kit.AliceUpn, Kit.AliceId) };
        for (var i = 1; i <= 62; i++)
        {
            accounts.Add(new($"u{i}@contoso.com", null));
        }

        var incident = Fixtures.Incident("identity-high") with { Accounts = accounts };
        var enriched = await kit.Enrichment.EnrichAsync(incident, PlaybookTypes.RespondInboxRule, default);

        Assert.Equal(2, enriched.Enrichment!.InboxRules.Count);
        Assert.All(enriched.Enrichment.InboxRules, r => Assert.True(r.Suspicious));
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("Only the first 50 of 63 accounts", StringComparison.Ordinal) && n.Contains("and 3 more", StringComparison.Ordinal));
    }
}

public class OAuthScopeTests
{
    [Theory]
    [InlineData("Mail.Read", true)]
    [InlineData(" Mail.ReadWrite ", true)]
    [InlineData("Files.ReadWrite.All", true)]
    [InlineData("offline_access", true)]
    [InlineData("full_access_as_user", true)]
    [InlineData("User.Read", false)]
    [InlineData("openid", false)]
    [InlineData("profile", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(null, false)]
    [InlineData("MailboxSettings.ReadWrite", true)]
    public void High_risk_scopes(string? scope, bool expected) => Assert.Equal(expected, OAuthGrantEnrichmentSource.IsHighRisk(scope));

    [Fact]
    public async Task OAuth_enrichment_covers_app_cap_missing_sp_unverified_publisher_and_tenant_wide_consent()
    {
        var kit = new Kit();
        var spId = "sp-1";
        var app1 = "11111111-1111-1111-1111-111111111111";
        kit.OAuthGrants.ServicePrincipals[app1] = new ServicePrincipalInfo(spId, app1, "SketchyApp", null, VerifiedPublisher: false);
        kit.OAuthGrants.Grants.Add(new OAuthGrant("grant-all-123456", spId, "AllPrincipals", null, "res-1", "Mail.Read User.Read"));
        kit.OAuthGrants.Grants.Add(new OAuthGrant("grant-other-1234", spId, "Principal", Kit.BobId, "res-1", "Mail.Read"));

        var apps = Enumerable.Range(1, 6).Select(i => new ApplicationEntity($"{i}{i}{i}{i}{i}{i}{i}{i}-1111-1111-1111-111111111111", $"App{i}")).ToList();
        var incident = Fixtures.Incident("identity-high") with { Applications = apps, Accounts = [new(Kit.AliceUpn, Kit.AliceId), new("ghost@contoso.com", null)] };

        var enriched = await kit.Enrichment.EnrichAsync(incident, PlaybookTypes.RespondOAuthConsent, default);

        Assert.Single(enriched.Enrichment!.OAuthGrants);
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("Only the first 5 of 6 apps", StringComparison.Ordinal));
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("no service principal", StringComparison.Ordinal));
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("tenant-wide admin consent", StringComparison.Ordinal));
        Assert.Contains(enriched.Enrichment.Notes, n => n.Contains("no verified publisher", StringComparison.Ordinal));
        Assert.Contains("ghost@contoso.com wasn't found in Entra ID, so their consents weren't checked.", enriched.Enrichment.Notes);
    }

    [Fact]
    public async Task Enrichment_sources_clamp_max_entities_and_handle_missing_users_and_blank_senders()
    {
        var kit = new Kit();
        kit.Config.Enrichment.MaxEntities = 0;
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [new("ghost@contoso.com", null), new(Kit.AliceUpn, Kit.AliceId)],
            Hosts = [new(Kit.Workstation, "ws-0042.corp.contoso.com"), new(Kit.DomainController, "dc01.corp.contoso.com")],
            Indicators = [],
            MailMessages = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", "alice@contoso.com", "   ", "Subj", [], "Delivered")],
        };

        var enriched = await kit.Enrichment.EnrichAsync(incident, PlaybookTypes.Notify, default);

        Assert.Contains(enriched.Enrichment!.Notes, n => n.Contains("not found in Entra ID", StringComparison.Ordinal));
        Assert.Contains("Only the first 1 of 2 accounts had their roles and risk looked up.", enriched.Enrichment.Notes);
        Assert.Contains(enriched.Enrichment.ProtectedAccounts, a => a.Contains("not checked: over 1 accounts", StringComparison.Ordinal));
        Assert.Single(enriched.Enrichment.Devices);
    }
}
