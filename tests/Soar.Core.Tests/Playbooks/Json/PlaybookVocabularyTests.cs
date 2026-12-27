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
        IEnrichmentSource[] sources =
        [
            new ProtectedAccountSource(_kit.IdentityGuard, _kit.Options), new ThreatIntelEnrichmentSource(_kit.ThreatIntel),
            new UserEnrichmentSource(_kit.Profiles, _kit.Directory, _kit.Options), new SignInEnrichmentSource(_kit.Hunting, _kit.Options),
            new DeviceEnrichmentSource(_kit.Defender, _kit.Options), new RelatedIncidentSource(_kit.SentinelLogs, _kit.Options),
            new EmailEnrichmentSource(_kit.Hunting, _kit.ThreatIntel, _kit.Options), new InboxRuleEnrichmentSource(_kit.MailboxRules, _kit.Options),
            new OAuthGrantEnrichmentSource(_kit.OAuthGrants, _kit.Directory, _kit.Options),
        ];
        var names = sources.Select(s => s.Name).ToHashSet();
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
                Sources = [SourceNames.Users, SourceNames.SignIns, SourceNames.Devices, SourceNames.ThreatIntel, SourceNames.Related, SourceNames.Email, SourceNames.ProtectedIdentities],
                Users = [new(Kit.AliceId, Kit.AliceUpn, "Alice", "Finance", "Chief Financial Officer", true, "High", ["Global Administrator"])],
                SignIns = [new(Kit.AliceUpn, 40, 25, ["AU", "RU"], [], [], now)],
                Devices = [new(Kit.Workstation, "ws-0042", "Windows11", "high", "Medium", "Active", "Laptops", ["kiosk"])],
                RelatedIncidents = [Related(true), Related(false)],
                ProtectedAccounts = ["alice"],
                Email = new EmailEnrichment
                {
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
            ["incident.relatedCount"] = "2", ["incident.repeatCount"] = "1", ["incident.threatIntelMatch"] = "true", ["incident.involvesProtectedIdentity"] = "true",
            ["incident.usersWhoClickedCount"] = "1", ["time.businessHours"] = "true",
            ["user.name"] = Kit.AliceUpn, ["user.riskLevel"] = "high", ["user.department"] = "Finance", ["user.jobTitle"] = "Chief Financial Officer",
            ["user.enabled"] = "true", ["user.isAdmin"] = "true", ["user.roles"] = "Global Administrator",
            ["signIns.count"] = "40", ["signIns.failures"] = "25", ["signIns.countryCount"] = "2", ["signIns.countries"] = "AU, RU",
            ["device.name"] = "ws-0042", ["device.riskScore"] = "High", ["device.exposure"] = "Medium", ["device.os"] = "Windows11", ["device.health"] = "Active",
            ["device.group"] = "Laptops", ["device.tags"] = "kiosk",
            ["indicator.type"] = "file", ["indicator.value"] = "abc", ["indicator.threatIntelMatch"] = "true",
            ["email.sender"] = "billing@bad.example", ["email.senderDomain"] = "bad.example", ["email.subject"] = "Overdue", ["email.threats"] = "Phish", ["email.isMalicious"] = "true",
        };
        Assert.Equal(expected.OrderBy(e => e.Key), PlaybookFacts.All.ToDictionary(f => f.Name, f => PlaybookFacts.Read(f.Name, context).Display).OrderBy(e => e.Key));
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
    public void Sender_domain_is_unknown_when_sender_is_not_an_email_address(string sender)
    {
        var mail = new MailMessageEntity("m1", Kit.AliceUpn, sender, "s", [], "Delivered");
        var context = new FactContext(new IncidentContext { IncidentArmId = "x", MailMessages = [mail] }, new SoarOptions()) { Mail = mail };
        Assert.False(PlaybookFacts.Read("email.senderDomain", context).Known);
    }
}
