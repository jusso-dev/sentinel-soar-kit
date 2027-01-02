using Soar.Core.Actions;
using Soar.Core.Actions.Indicators;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks.Json;

/// <summary>The catalogue JSON playbooks are written against must agree with the actions and sources that run.</summary>
public class PlaybookVocabularyTests
{
    private readonly Kit _kit = new();

    [Fact]
    public void Every_action_is_offered_and_every_offered_action_exists() =>
        Assert.Equal(ActionNames.All.Order(), PlaybookActions.All.Select(a => a.Name).Order());

    [Fact]
    public void An_action_can_only_be_automatic_if_its_class_allows_it()
    {
        foreach (var offered in PlaybookActions.All)
        {
            var action = _kit.Actions.Find(offered.Name);
            // Block-indicator decides per indicator type; the planner and the action both check it.
            var allowed = action.DefaultMode != ActionMode.RequiresApproval || action is BlockIndicatorAction;
            Assert.True(offered.CanBeAutomatic == allowed, offered.Name);
            Assert.True(offered.CanUndo == action.CanUndo, offered.Name);
            Assert.Equal(offered.NotifyOnly, action.DefaultMode == ActionMode.Notify);
        }
    }

    [Fact]
    public async Task Every_undoable_action_really_has_a_rollback()
    {
        foreach (var action in ActionNames.All.Select(_kit.Actions.Find))
        {
            var result = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.AliceId, "x", "c"), default);
            var none = result.Message.Contains("has no automated rollback", StringComparison.Ordinal);
            Assert.True(action.CanUndo != none, action.Name);
        }
    }

    [Fact]
    public void Every_fact_and_target_names_a_real_enrichment_source()
    {
        var names = _kit.Sources.Select(s => s.Name).ToHashSet();
        var used = PlaybookFacts.All.Select(f => f.Source).OfType<string>()
            .Concat(PlaybookActions.All.SelectMany(a => a.Sources.Concat(a.Targets.SelectMany(t => t.Sources)))).Distinct();
        Assert.All(used, s => Assert.Contains(s, names));
    }

    [Fact]
    public void A_fact_nobody_looked_up_is_unknown_not_empty()
    {
        var bare = new FactContext(Fixtures.Incident("identity-high"), new SoarOptions());
        var user = bare.Each(FactScope.User).First();
        foreach (var fact in PlaybookFacts.All.Where(f => f.Source is not null && f.Scope is FactScope.Incident or FactScope.User))
        {
            if (fact.Source is not null)
            {
                Assert.False(PlaybookFacts.Read(fact.Name, user).Known, fact.Name);
            }
        }
    }

    /// <summary>Every fact, read from an incident where everything was looked up. A new fact must be added here.</summary>
    [Fact]
    public void Every_fact_reads_the_right_value()
    {
        var account = new AccountEntity(Kit.AliceUpn, Kit.AliceId);
        var host = new HostEntity(Kit.Workstation, "ws-0042");
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, "billing@bad.example", "Overdue", ["Phish"], "Delivered");
        var indicator = new IndicatorEntity(IndicatorType.FileSha256, "abc", ThreatIntelMatch: true);
        var now = new DateTimeOffset(2026, 11, 17, 10, 0, 0, TimeSpan.Zero);
        RelatedIncident Related(bool same) => new("x", 1, "t", "Low", "New", now, null, same);
        var incident = new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId, IncidentNumber = 1042, Title = "Travel", Severity = IncidentSeverity.High,
            ProductNames = ["Microsoft Sentinel"], Labels = ["vip"], Tactics = ["InitialAccess"], Alerts = [new IncidentAlert("a", "Impossible travel")],
            Accounts = [account], Hosts = [host], MailMessages = [mail], Indicators = [indicator],
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = now,
                Sources = [SourceNames.Users, SourceNames.SignIns, SourceNames.Devices, SourceNames.Files, SourceNames.ThreatIntel, SourceNames.Related, SourceNames.Email, SourceNames.ProtectedIdentities],
                Files = [new("abc", 2, [], null), new("def", 7, [], null)],
                Users = [new(Kit.AliceId, Kit.AliceUpn, "Alice", "Finance", "Chief Financial Officer", true, "High", ["Global Administrator"])
                {
                    RiskDetections = [new RiskDetection("leakedCredentials", "high", "atRisk", now, "AU", "203.0.113.5")],
                }],
                SignIns = [new(Kit.AliceUpn, 40, 25, ["AU", "RU"], [], ["Microsoft Teams", "Azure Portal"], now)],
                Devices = [new(Kit.Workstation, "ws-0042", "Windows11", "high", "Medium", "Active", "Laptops", ["kiosk"]) { VpnAddress = "10.8.0.4" }],
                RelatedIncidents = [Related(true), Related(false)],
                ProtectedAccounts = ["alice"],
                Email = new EmailEnrichment
                {
                    Copies = [new("m1", Kit.AliceUpn, "billing@bad.example", "Overdue", ["Phish"], "Inbox", new EmailAuthResult("pass", "pass", "pass", "pass"), now, false)],
                    OpensChecked = true,
                    Opened = [new(Kit.AliceUpn, "ws-1", now), new(Kit.AliceUpn, "ws-2", now), new(Kit.BobUpn, "ws-3", now), new(null, "ws-4", now)],
                    ClicksChecked = true,
                    Clicks = [new(Kit.AliceUpn, "u", "ClickAllowed", [], now, null), new(Kit.AliceUpn, "u2", "ClickAllowed", [], now, null), new(Kit.BobUpn, "u", "ClickBlocked", [], now, null)],
                },
            },
        };
        var context = new FactContext(incident, new SoarOptions()) { Account = account, Host = host, Mail = mail, Indicator = indicator };

        var expected = new Dictionary<string, string>
        {
            ["incident.title"] = "Travel", ["incident.alertNames"] = "Impossible travel", ["incident.severity"] = "High", ["incident.products"] = "Microsoft Sentinel", ["incident.tags"] = "vip",
            ["incident.tactics"] = "InitialAccess", ["incident.number"] = "1042", ["incident.accountCount"] = "1", ["incident.deviceCount"] = "1",
            ["incident.indicatorCount"] = "1", ["incident.emailCount"] = "1", ["incident.emailCopyCount"] = "1",
            ["incident.relatedCount"] = "2", ["incident.repeatCount"] = "1", ["incident.threatIntelMatch"] = "true", ["incident.involvesProtectedIdentity"] = "true",
            ["incident.usersWhoClickedCount"] = "1", ["incident.usersWhoOpenedCount"] = "2", ["incident.fileDeviceCount"] = "7", ["time.businessHours"] = "true",
            ["user.name"] = Kit.AliceUpn, ["user.displayName"] = "Alice", ["user.riskLevel"] = "high", ["user.riskDetectionTypes"] = "leakedCredentials",
            ["user.department"] = "Finance", ["user.jobTitle"] = "Chief Financial Officer",
            ["user.enabled"] = "true", ["user.isAdmin"] = "true", ["user.roles"] = "Global Administrator",
            ["signIns.count"] = "40", ["signIns.failures"] = "25", ["signIns.countryCount"] = "2", ["signIns.countries"] = "AU, RU", ["signIns.apps"] = "Microsoft Teams, Azure Portal",
            ["device.name"] = "ws-0042", ["device.riskScore"] = "High", ["device.exposure"] = "Medium", ["device.os"] = "Windows11", ["device.health"] = "Active",
            ["device.group"] = "Laptops", ["device.tags"] = "kiosk", ["device.onVpn"] = "true",
            ["indicator.type"] = "file", ["indicator.value"] = "abc", ["indicator.threatIntelMatch"] = "true",
            ["email.sender"] = "billing@bad.example", ["email.senderDomain"] = "bad.example", ["email.subject"] = "Overdue", ["email.threats"] = "Phish",
            ["email.isMalicious"] = "true", ["email.authPassed"] = "true",
        };
        Assert.Equal(expected.OrderBy(e => e.Key), PlaybookFacts.All.ToDictionary(f => f.Name, f => PlaybookFacts.Read(f.Name, context).Display).OrderBy(e => e.Key));
    }

    [Fact]
    public async Task Sign_ins_of_an_account_past_the_limit_are_unknown_and_not_zero()
    {
        _kit.Config.Enrichment.MaxEntities = 2;
        var incident = Fixtures.Incident("identity-high") with { Accounts = [.. Enumerable.Range(0, 3).Select(i => new AccountEntity($"user{i}@contoso.com", null))] };
        incident = await new SignInEnrichmentSource(_kit.Hunting, _kit.Options).EnrichAsync(incident, default);
        incident = incident with { Enrichment = incident.Enrichment! with { Sources = [SourceNames.SignIns] } };

        string Failures(int user) => PlaybookFacts.Read("signIns.failures", new FactContext(incident, _kit.Config) { Account = incident.Accounts[user] }).Display;
        Assert.Equal(["0", "0", "unknown"], [Failures(0), Failures(1), Failures(2)]);
        Assert.Contains("Only the first 2 of 3 accounts had their sign-ins looked up.", incident.Enrichment!.Notes);
    }

    /// <summary>The alert for a reported phish has no verdict. Defender's mail tables may, for that message and no other.</summary>
    [Theory]
    [InlineData(null, null, null, "unknown")]
    [InlineData(null, "m1", "Phish", "true")]
    [InlineData(null, "M1", null, "false")]
    [InlineData(null, "m2", "Phish", "unknown")]
    [InlineData("Spam", null, null, "false")]
    [InlineData("Phish", "m1", null, "true")]
    public void An_emails_verdict_comes_from_the_alert_and_the_mail_tables(string? onAlert, string? copyId, string? onCopy, string expected)
    {
        static string[] Threats(string? t) => t is null ? [] : [t];
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, null, "s", Threats(onAlert), null);
        EmailCopy[] copies = copyId is null ? [] : [new(copyId, Kit.BobUpn, null, "s", Threats(onCopy), null, new EmailAuthResult(null, null, null, null), null, false)];
        var incident = Fixtures.Incident("phish-user-reported") with { MailMessages = [mail], Enrichment = new IncidentEnrichment { Email = new EmailEnrichment { Copies = copies } } };

        Assert.Equal(expected, PlaybookFacts.Read("email.isMalicious", new FactContext(incident, new SoarOptions()) { Mail = mail }).Display);
    }

    [Fact]
    public void A_user_with_no_sign_ins_has_zero_but_only_if_we_looked()
    {
        var context = new FactContext(new IncidentContext { IncidentArmId = "x", Accounts = [new(Kit.BobUpn, null)], Enrichment = new IncidentEnrichment { Sources = [SourceNames.SignIns] } }, new SoarOptions())
            .Each(FactScope.User).Single();
        Assert.Equal("0", PlaybookFacts.Read("signIns.count", context).Display);
        Assert.False(PlaybookFacts.Read("signIns.count", context with { Incident = context.Incident with { Enrichment = null } }).Known);
    }

    [Theory]
    [InlineData("Microsoft Defender for Endpoint", "Microsoft Defender Advanced Threat Protection", true)]
    [InlineData("azure sentinel", "Microsoft Sentinel", true)]
    [InlineData("Microsoft Defender for Endpoint", "Microsoft Defender for Identity", false)]
    [InlineData("Contoso Scanner", "contoso scanner", true)]
    public void Old_and_new_product_names_match(string a, string b, bool same) => Assert.Equal(same, ProductNames.Same(a, b));

    [Theory]
    [InlineData("not-an-email")]
    [InlineData("@bad.example")]
    [InlineData("alice@")]
    [InlineData("  @bad.example")]
    [InlineData("alice@   ")]
    public void Sender_domain_is_unknown_when_sender_is_not_an_email_address(string sender)
    {
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, sender, "s", [], "Delivered");
        var context = new FactContext(new IncidentContext { IncidentArmId = "x", MailMessages = [mail] }, new SoarOptions()) { Mail = mail };
        Assert.False(PlaybookFacts.Read("email.senderDomain", context).Known);
    }

    [Theory]
    [InlineData(" alice@good.example ", "good.example")]
    [InlineData("\"a@b\"@good.example", "good.example")]
    public void Sender_domain_trims_and_uses_last_at(string sender, string expected)
    {
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, sender, "s", [], "Delivered");
        var context = new FactContext(new IncidentContext { IncidentArmId = "x", MailMessages = [mail] }, new SoarOptions()) { Mail = mail };
        Assert.Equal(expected, PlaybookFacts.Read("email.senderDomain", context).Display);
    }

    [Fact]
    public void Object_id_only_account_does_not_match_another_user_with_null_or_empty_upn()
    {
        var alice = new AccountEntity(null, Kit.AliceId);
        var incident = new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            Accounts = [alice],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Users],
                Users =
                [
                    new UserEnrichment(Kit.BobId, null!, "Bob", "IT", "Admin", true, "high", ["Global Administrator"]),
                    new UserEnrichment(Kit.BreakGlassId, "", "BG", "Sec", "BG", true, "high", []),
                ],
            },
        };
        var context = new FactContext(incident, new SoarOptions()) { Account = alice };

        Assert.False(PlaybookFacts.Read("user.riskLevel", context).Known);
        Assert.False(PlaybookFacts.Read("user.isAdmin", context).Known);
        Assert.Equal(Kit.AliceId, PlaybookFacts.Read("user.name", context).Display);

        // When Alice's own enrichment appears after null-UPN users, it matches Alice.
        var withAlice = context with
        {
            Incident = incident with
            {
                Enrichment = incident.Enrichment! with
                {
                    Users = [.. incident.Enrichment.Users, new UserEnrichment(Kit.AliceId, Kit.AliceUpn, "Alice", "Finance", "Analyst", true, "low", [])],
                },
            },
        };
        Assert.Equal("low", PlaybookFacts.Read("user.riskLevel", withAlice).Display);
        Assert.Equal(Kit.AliceUpn, PlaybookFacts.Read("user.name", withAlice).Display);
    }

    [Fact]
    public void Blank_machine_id_and_blank_upn_do_not_match_enrichment_records()
    {
        var host = new HostEntity("  ", "  ");
        var account = new AccountEntity(null, Kit.AliceId);
        var incident = new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            Accounts = [account],
            Hosts = [host],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Users, SourceNames.SignIns, SourceNames.Devices],
                Users = [new UserEnrichment(Kit.AliceId, "  ", null, null, null, true, "low", [])],
                SignIns = [new SignInSummary("  ", 99, 10, ["AU"], [], [], DateTimeOffset.UnixEpoch)],
                Devices = [new DeviceEnrichment("  ", "ws-blank", "Windows11", "High", "High", "Active", "Servers", [])],
            },
        };
        var context = new FactContext(incident, new SoarOptions()) { Account = account, Host = host };

        Assert.False(PlaybookFacts.Read("signIns.count", context).Known);
        Assert.False(PlaybookFacts.Read("device.riskScore", context).Known);
        Assert.Equal(Kit.AliceId, PlaybookFacts.Read("user.name", context).Display);
    }

    [Fact]
    public void Device_name_falls_back_past_blank_host_name()
    {
        var host = new HostEntity(Kit.Workstation, "  ");
        var incident = new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            Hosts = [host],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Devices],
                Devices = [new DeviceEnrichment(Kit.Workstation, "ws-real.contoso.com", "Windows11", "Low", "Low", "Active", null, [])],
            },
        };
        var context = new FactContext(incident, new SoarOptions()) { Host = host };
        Assert.Equal("ws-real.contoso.com", PlaybookFacts.Read("device.name", context).Display);
    }

    [Fact]
    public void Threat_intel_fact_is_true_when_email_enrichment_found_matches_and_click_count_ignores_blank_upns()
    {
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, null, "Sub", [], "Delivered");
        var incident = new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            MailMessages = [mail],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Email],
                ThreatIntelMatches = ["evil.example"],
                Email = new EmailEnrichment
                {
                    ClicksChecked = true,
                    Clicks =
                    [
                        new UrlClick("", "https://evil.example", "ClickAllowed", [], DateTimeOffset.UnixEpoch, null),
                        new UrlClick("  ", "https://evil.example", "ClickAllowed", [], DateTimeOffset.UnixEpoch, null),
                        new UrlClick(Kit.AliceUpn, "https://evil.example", "ClickAllowed", [], DateTimeOffset.UnixEpoch, null),
                    ],
                },
            },
        };
        var context = new FactContext(incident, new SoarOptions());

        Assert.Equal("true", PlaybookFacts.Read("incident.threatIntelMatch", context).Display);
        Assert.Equal("1", PlaybookFacts.Read("incident.usersWhoClickedCount", context).Display);
    }

    /// <summary>close-informational closes an incident on "no match", so it has to mean that everything was looked up.</summary>
    [Theory]
    [InlineData("""{"kind":"Ip","properties":{"address":"999.1.1.1"}}""", false)]
    [InlineData("""{"kind":"Url","properties":{"url":"evil.example/no-scheme"}}""", false)]
    [InlineData("""{"kind":"FileHash","properties":{"algorithm":"SHA256","hashValue":"cut off"}}""", false)]
    [InlineData("""{"kind":"FileHash","properties":{"algorithm":"SHA256AC","hashValue":"x"}}""", true)]
    [InlineData("""{"kind":"Account","properties":{"accountName":"SYSTEM","ntDomain":"NT AUTHORITY"}}""", true)]
    public void No_threat_intel_match_is_only_said_when_every_indicator_was_read(string entity, bool known)
    {
        var payload = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json("device-low"))!;
        payload["object"]!["properties"]!["relatedEntities"]!.AsArray().Add(System.Text.Json.Nodes.JsonNode.Parse(entity));
        Assert.True(Soar.Core.Parsing.SentinelIncidentParser.TryParse(payload.ToJsonString(), out var incident, out var error), error);
        var enriched = incident! with { Enrichment = new IncidentEnrichment { Sources = [SourceNames.ThreatIntel] } };

        var fact = PlaybookFacts.Read("incident.threatIntelMatch", new FactContext(enriched, new SoarOptions()));
        Assert.Equal((known, known ? "false" : FactValue.Unknown.Display), (fact.Known, fact.Display));
    }

    [Theory]
    [InlineData(0, 1, null)]
    [InlineData(0, 0, "0")]
    [InlineData(3, 1, "3")]
    public void A_file_on_a_device_is_never_on_no_devices(int seen, int hosts, string? expected)
    {
        var incident = new IncidentContext
        {
            IncidentArmId = "x",
            Hosts = [.. Enumerable.Repeat(new HostEntity(Kit.Workstation, "ws-1"), hosts)],
            Enrichment = new IncidentEnrichment { Sources = [SourceNames.Files], Files = [new FileEnrichment("h", seen, [], null)] },
        };
        var fact = PlaybookFacts.Read("incident.fileDeviceCount", new FactContext(incident, new SoarOptions()));
        Assert.Equal(expected, fact.Known ? fact.Display : null);
    }

    [Fact]
    public void Fact_lookup_helpers_handle_null_and_empty_inputs_safely()
    {
        var context = new FactContext(new IncidentContext { IncidentArmId = "x" }, new SoarOptions());
        Assert.False(PlaybookFacts.TryGet(null!, out _));
        Assert.False(PlaybookFacts.TryGet("", out _));
        Assert.False(PlaybookFacts.TryParseLookup(null!, out _, out _));
        Assert.False(PlaybookFacts.TryParseLookup("", out _, out _));
        Assert.False(PlaybookFacts.Read(null!, context).Known);
        Assert.False(PlaybookFacts.Read("", context).Known);
        Assert.Equal(["a", "b"], FactValue.List(["a", null!, "b"]).Items);
        Assert.Equal("ip", PlaybookFacts.IndicatorTypeName(IndicatorType.IpAddress));
        Assert.Equal("domain", PlaybookFacts.IndicatorTypeName(IndicatorType.DomainName));
        Assert.Equal("url", PlaybookFacts.IndicatorTypeName(IndicatorType.Url));
        Assert.Equal("file", PlaybookFacts.IndicatorTypeName(IndicatorType.FileSha256));
        Assert.False(context.Has((FactScope)999));
        Assert.Single(context.Each(FactScope.Incident));
        var noSender = new MailMessageEntity("m1", Kit.AliceUpn, null, "s", [], null);
        Assert.False(PlaybookFacts.Read("email.senderDomain", context with { Mail = noSender }).Known);
    }

    [Fact]
    public void New_soc_facts_fail_closed_when_data_is_truncated_unconfigured_or_unavailable()
    {
        var account = new AccountEntity(Kit.AliceUpn, Kit.AliceId);
        var host = new HostEntity(Kit.Workstation, "ws-0042");
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, "sender@example.net", "Hello", [], "Delivered");

        // incident.indicatorCount fails closed when not all indicators were read.
        var unreadIndicators = new IncidentContext { IncidentArmId = "x", Indicators = [new(IndicatorType.IpAddress, "203.0.113.1")], RejectedEntities = ["IpAddress: invalid"] };
        Assert.False(PlaybookFacts.Read("incident.indicatorCount", new FactContext(unreadIndicators, new SoarOptions())).Known);

        // incident.emailCopyCount deduplicates recipients and fails closed when truncated or unread.
        var copy1 = new EmailCopy("m1", Kit.AliceUpn, null, "s", [], "Inbox", EmailAuthResult.Unknown, null, false);
        var copy1Dup = new EmailCopy("m1", Kit.AliceUpn.ToUpperInvariant(), null, "s", [], "Inbox", EmailAuthResult.Unknown, null, false);
        var copy2 = new EmailCopy("m2", Kit.BobUpn, null, "s", [], "Inbox", EmailAuthResult.Unknown, null, true);
        var copyBlank = new EmailCopy("m3", " ", null, "s", [], "Inbox", EmailAuthResult.Unknown, null, true);
        var okCopies = new IncidentContext { IncidentArmId = "x", Enrichment = new IncidentEnrichment { Sources = [SourceNames.Email], Email = new EmailEnrichment { Copies = [copy1, copy1Dup, copy2, copyBlank] } } };
        Assert.Equal("2", PlaybookFacts.Read("incident.emailCopyCount", new FactContext(okCopies, new SoarOptions())).Display);
        var truncCopies = okCopies with { Enrichment = okCopies.Enrichment! with { Email = okCopies.Enrichment.Email! with { CopiesTruncated = true } } };
        Assert.False(PlaybookFacts.Read("incident.emailCopyCount", new FactContext(truncCopies, new SoarOptions())).Known);
        var unreadCopies = okCopies with { Enrichment = okCopies.Enrichment! with { Email = okCopies.Enrichment.Email! with { UnreadCopies = 1 } } };
        Assert.False(PlaybookFacts.Read("incident.emailCopyCount", new FactContext(unreadCopies, new SoarOptions())).Known);

        // user.riskDetectionTypes: empty list only when Entra ID P2 is licensed and lookup succeeded; unknown otherwise.
        var bareUser = new IncidentContext
        {
            IncidentArmId = "x",
            Accounts = [account],
            Enrichment = new IncidentEnrichment { Sources = [SourceNames.Users], Users = [new(Kit.AliceId, Kit.AliceUpn, " ", null, null, true, "none", [])] },
        };
        var p2On = new SoarOptions { Licences = new LicenceOptions { EntraIdP2 = true } };
        var p2Off = new SoarOptions { Licences = new LicenceOptions { EntraIdP2 = false } };
        Assert.False(PlaybookFacts.Read("user.displayName", new FactContext(bareUser, p2On) { Account = account }).Known);
        var noneDetections = PlaybookFacts.Read("user.riskDetectionTypes", new FactContext(bareUser, p2On) { Account = account });
        Assert.True(noneDetections.Known);
        Assert.Empty(noneDetections.Items);
        Assert.False(PlaybookFacts.Read("user.riskDetectionTypes", new FactContext(bareUser, p2Off) { Account = account }).Known);
        var failedDetections = bareUser with { Enrichment = bareUser.Enrichment! with { Notes = ["Risk detections unavailable (HttpRequestException)."] } };
        Assert.False(PlaybookFacts.Read("user.riskDetectionTypes", new FactContext(failedDetections, p2On) { Account = account }).Known);

        // device.onVpn: unknown when OnVpn isn't checked (no vpnRanges or no valid IPs), false when checked and off VPN, true when VpnAddress is set.
        var uncheckedDevice = new IncidentContext
        {
            IncidentArmId = "x",
            Hosts = [host],
            Enrichment = new IncidentEnrichment { Sources = [SourceNames.Devices], Devices = [new(Kit.Workstation, "ws-0042", "Windows11", "Low", "Low", "Active", null, [])] },
        };
        var withVpnConfig = new SoarOptions { Enrichment = new EnrichmentOptions { VpnRanges = ["10.8.0.0/24"] } };
        Assert.False(PlaybookFacts.Read("device.onVpn", new FactContext(uncheckedDevice, withVpnConfig) { Host = host }).Known);
        var checkedOffVpn = uncheckedDevice with
        {
            Enrichment = uncheckedDevice.Enrichment! with { Devices = [uncheckedDevice.Enrichment.Devices[0] with { OnVpn = false }] },
        };
        Assert.Equal("false", PlaybookFacts.Read("device.onVpn", new FactContext(checkedOffVpn, withVpnConfig) { Host = host }).Display);

        // signIns.apps fails closed when ApplicationsTruncated is true.
        var truncApps = new IncidentContext
        {
            IncidentArmId = "x",
            Accounts = [account],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.SignIns],
                SignInsFor = [Kit.AliceUpn],
                SignIns = [new(Kit.AliceUpn, 20, 0, ["AU"], [], ["Microsoft Teams"], DateTimeOffset.UnixEpoch) { ApplicationsTruncated = true }],
            },
        };
        Assert.False(PlaybookFacts.Read("signIns.apps", new FactContext(truncApps, new SoarOptions()) { Account = account }).Known);

        // user.riskDetectionTypes uses AllRiskDetectionTypes so types beyond the 10-item presentation cap are kept.
        var manyDetections = new IncidentContext
        {
            IncidentArmId = "x",
            Accounts = [account],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.Users],
                Users = [new(Kit.AliceId, Kit.AliceUpn, "Alice", null, null, true, "high", [])
                {
                    RiskDetections = [new RiskDetection("anonymizedIPAddress", "medium", "atRisk", DateTimeOffset.UnixEpoch, null, null)],
                    AllRiskDetectionTypes = ["anonymizedIPAddress", "leakedCredentials"],
                }],
            },
        };
        Assert.Equal("anonymizedIPAddress, leakedCredentials", PlaybookFacts.Read("user.riskDetectionTypes", new FactContext(manyDetections, p2On) { Account = account }).Display);

        // email.authPassed: unknown when auth is missing, unknown if any matching copy lacks auth or copies are truncated/unread, false if any copy failed.
        var unknownAuth = new IncidentContext
        {
            IncidentArmId = "x",
            MailMessages = [mail],
            Enrichment = new IncidentEnrichment { Sources = [SourceNames.Email], Email = new EmailEnrichment { Copies = [copy1] } },
        };
        Assert.False(PlaybookFacts.Read("email.authPassed", new FactContext(unknownAuth, new SoarOptions()) { Mail = mail }).Known);
        var mixedMissingAuth = unknownAuth with
        {
            Enrichment = unknownAuth.Enrichment! with
            {
                Email = new EmailEnrichment
                {
                    Copies =
                    [
                        new EmailCopy("m1", Kit.AliceUpn, null, "s", [], "Inbox", new EmailAuthResult("pass", "pass", "pass", "pass"), null, false),
                        copy1,
                    ],
                },
            },
        };
        Assert.False(PlaybookFacts.Read("email.authPassed", new FactContext(mixedMissingAuth, new SoarOptions()) { Mail = mail }).Known);
        var truncatedPassAuth = unknownAuth with
        {
            Enrichment = unknownAuth.Enrichment! with
            {
                Email = new EmailEnrichment
                {
                    CopiesTruncated = true,
                    Copies = [new EmailCopy("m1", Kit.AliceUpn, null, "s", [], "Inbox", new EmailAuthResult("pass", "pass", "pass", "pass"), null, false)],
                },
            },
        };
        Assert.False(PlaybookFacts.Read("email.authPassed", new FactContext(truncatedPassAuth, new SoarOptions()) { Mail = mail }).Known);
        var failedAuth = unknownAuth with
        {
            Enrichment = unknownAuth.Enrichment! with
            {
                Email = new EmailEnrichment
                {
                    CopiesTruncated = true,
                    Copies =
                    [
                        new EmailCopy("m1", Kit.AliceUpn, null, "s", [], "Inbox", new EmailAuthResult("pass", "pass", "pass", "pass"), null, false),
                        new EmailCopy("m1", Kit.BobUpn, null, "s", [], "Inbox", new EmailAuthResult("fail", "none", "fail", "fail"), null, false),
                    ],
                },
            },
        };
        Assert.Equal("false", PlaybookFacts.Read("email.authPassed", new FactContext(failedAuth, new SoarOptions()) { Mail = mail }).Display);
    }
}
