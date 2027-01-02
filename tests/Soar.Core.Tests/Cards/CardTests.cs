using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Testing;

namespace Soar.Core.Tests.Cards;

public class CardTextTests
{
    /// <summary>An app can be called "Payroll" followed by a character that shows the rest of the line back to front.</summary>
    /// <summary>Names aren't counted when a plan is split over cards. Teams refuses a card that's too big, and then nobody is asked.</summary>
    [Theory]
    [InlineData(TargetKind.User, 600)]
    [InlineData(TargetKind.User, 40)]
    [InlineData(TargetKind.Email, 600)]
    [InlineData(TargetKind.Email, 40)]
    public void Full_cards_with_the_longest_names_still_fit(TargetKind kind, int reason)
    {
        var ids = Enumerable.Range(0, 60).Select(i => $"{i:00000000}-1111-2222-3333-444444444444").ToList();
        var incident = Fixtures.Incident("identity-high") with
        {
            Title = new string('語', 300),
            Accounts = [.. ids.Select(i => new AccountEntity(new string('a', 64) + "@" + string.Join('.', Enumerable.Repeat(new string('b', 60), 3)) + ".example", i))],
            MailMessages = [.. ids.Select(i => new MailMessageEntity(i, Kit.AliceUpn, $"{i}@{new string('b', 60)}.example", new string('語', 300), [], null))],
            Enrichment = new IncidentEnrichment { InboxRules = [.. ids.Select(i => new InboxRuleFinding(Kit.AliceId, i, new string('語', 200), true, true, ["y"], new string('語', 200)))] },
        };
        var steps = ids.Select(i => new PlannedStep(ActionNames.DisableUser, kind, i, ActionMode.RequiresApproval, new string('語', reason))).ToList();
        foreach (var card in SoarCards.SplitForApproval(steps))
        {
            var json = SoarCards.Approval(new ApprovalRequest("inst", incident.IncidentArmId, incident.Title, incident.Severity, card, [.. ids.Select(_ => new string('語', 400))], TimeSpan.FromHours(4), "c") { Incident = incident });
            var bytes = System.Text.Encoding.UTF8.GetByteCount(json.ToJsonString(new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
            Assert.True(bytes <= SoarCards.MaxCardBytes, $"{bytes} bytes for {card.Count} steps");
        }
    }

    /// <summary>
    /// Whoever takes over a mailbox chooses the name of its forwarding rule, and whoever registers an app chooses its name. A
    /// long one must not push what the thing does off the line an approver reads.
    /// </summary>
    [Fact]
    public void A_long_name_chosen_by_an_attacker_doesnt_push_out_what_the_thing_does()
    {
        var kit = new Kit();
        var name = "Weekly newsletter from the finance team " + new string('.', 480);
        var rules = Fixtures.Incident("inbox-rule") with
        {
            Accounts = [new(Kit.AliceUpn, Kit.AliceId)],
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.InboxRules],
                InboxRules = [new(Kit.AliceId, "r1", name, true, true, ["forwards to external address drop@attacker.example"], "forward to drop@attacker.example")],
            },
        };
        var consents = Fixtures.Incident("oauth-consent") with
        {
            Enrichment = new IncidentEnrichment
            {
                Sources = [SourceNames.OAuthGrants],
                OAuthGrants = [new("grantAliceAbcdef", "app", name, null, "sp", "res", "Principal", Kit.AliceId, Kit.AliceUpn, ["Mail.ReadWrite"], ["Mail.ReadWrite"])],
            },
        };
        var forward = Assert.Single(kit.Decisions.Plan(rules, PlaybookTypes.RespondInboxRule).Steps);
        var revoke = kit.Decisions.Plan(consents, PlaybookTypes.RespondOAuthConsent).Steps.First(s => s.ActionName == ActionNames.RevokeOAuthGrant);

        // What the card shows of a step (SoarCards.Approval).
        static string Line(PlannedStep step, IncidentContext incident) => CardText.Safe(SoarCards.DescribeStep(step, incident), 400);
        Assert.Contains("drop@attacker.example", Line(forward, rules), StringComparison.Ordinal);
        Assert.Contains("Mail.ReadWrite", Line(revoke, consents), StringComparison.Ordinal);
    }

    /// <summary>A blocked address can be longer than the line. The warning has one of its own, so it's never the part cut off.</summary>
    [Fact]
    public void A_warning_that_others_rely_on_it_is_on_the_card_however_long_the_target_is()
    {
        var url = "https://attacker.example/" + new string('a', 1500);
        var step = new PlannedStep(ActionNames.BlockIndicator, TargetKind.Indicator, url, ActionMode.RequiresApproval, "Done earlier",
            Undo: new(Kit.IncidentArmId, ActionNames.BlockIndicator, url, "1", "c", null))
        { Warning = "incident 7 also relies on this, and undoing it lifts it there too" };
        var card = SoarCards.Approval(new ApprovalRequest("inst", Kit.IncidentArmId, "t", IncidentSeverity.High, [step], [], TimeSpan.FromHours(1), "c")).ToJsonString();

        Assert.Contains("incident 7 also relies on this", card, StringComparison.Ordinal);
    }

    /// <summary>A release before this one doesn't know about warnings, and must split a waiting card as this one did.</summary>
    [Fact]
    public void Warnings_dont_change_which_steps_are_on_a_card_and_it_still_fits()
    {
        var incidents = string.Join(", ", Enumerable.Repeat(new string('a', 36), 3));
        var steps = Enumerable.Range(0, 60).Select(i => new PlannedStep(ActionNames.BlockIndicator, TargetKind.Indicator,
            $"https://attacker.example/{i}/{new string('p', 450)}", ActionMode.RequiresApproval, "Done earlier",
            Undo: new(Kit.IncidentArmId, ActionNames.BlockIndicator, "x", "1", "c", null))
        { Warning = $"{incidents} and 7 more also rely on this, and undoing it lifts it there too" }).ToList();

        var cards = SoarCards.SplitForApproval(steps);
        var before = SoarCards.SplitForApproval([.. steps.Select(s => s with { Warning = null })]);

        Assert.Equal(before.Select(c => c.Count), cards.Select(c => c.Count));
        Assert.All(cards, part => Assert.True(System.Text.Encoding.UTF8.GetByteCount(SoarCards.Approval(
            new ApprovalRequest("inst", Kit.IncidentArmId, "t", IncidentSeverity.High, part, [], TimeSpan.FromHours(1), "c")).ToJsonString()) <= SoarCards.MaxCardBytes));
    }

    [Fact]
    public void Each_target_gets_the_name_that_belongs_to_it()
    {
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [new(Kit.AliceUpn, Kit.AliceId), new(null, Kit.BobId)],
            Hosts = [new(Kit.Workstation, "ws-0042")],
            MailMessages = [new("m1", Kit.AliceUpn, "a@b.example", new string('é', 300), [], null)],
            Enrichment = new IncidentEnrichment { Users = [new(Kit.BobId, Kit.BobUpn, null, null, null, true, null, [])] },
        };
        string Name(TargetKind kind, string target) => SoarCards.TargetName(new(ActionNames.DisableUser, kind, target, ActionMode.Auto, "r"), incident);

        Assert.Equal($"{Kit.AliceUpn} ({Kit.AliceId})", Name(TargetKind.User, Kit.AliceId.ToUpperInvariant().ToLowerInvariant()));
        Assert.Equal($"{Kit.BobUpn} ({Kit.BobId})", Name(TargetKind.User, Kit.BobId));
        Assert.Equal(Kit.AliceUpn, Name(TargetKind.User, Kit.AliceUpn));
        Assert.Equal($"ws-0042 ({Kit.Workstation})", Name(TargetKind.Device, Kit.Workstation));
        Assert.Equal($"\"{new string('é', 80)}…\" (m1)", Name(TargetKind.Email, "m1"));
        // Not on this incident, for example when undoing something from one that was merged into it.
        Assert.Equal(Kit.GlobalAdminId, Name(TargetKind.User, Kit.GlobalAdminId));

        // A near copy isn't on the incident, and an app chooses its own name and how many scopes it asks for.
        var grant = new OAuthGrantFinding("grant1", "app", "Mail Helper", null, "sp", "res", "Principal", Kit.BobId, Kit.BobUpn, [], ["Mail.Read"]);
        incident = incident with
        {
            Accounts = [],
            Enrichment = new IncidentEnrichment { OAuthGrants = [grant], Email = new EmailEnrichment { Copies = [new("m2", Kit.BobUpn, null, "Invoice", [], null, new(null, null, null, null), null, true)] } },
        };
        Assert.Equal("\"Invoice\" (m2)", Name(TargetKind.Email, "m2"));
        Assert.Equal($"{Kit.BobUpn} ({Kit.BobId})", Name(TargetKind.User, Kit.BobId));
        var revoke = new PlannedStep(ActionNames.RevokeOAuthGrant, TargetKind.Grant, "grant1", ActionMode.RequiresApproval, "Consent", new Dictionary<string, string>
        {
            ["principalId"] = Kit.BobId, ["scope"] = new string('s', 500), ["summary"] = "Mail.Read",
        });
        Assert.Equal($"revoke-oauth-grant on Mail Helper for {Kit.BobUpn} (grant1). Consent. Mail.Read", SoarCards.DescribeStep(revoke, incident));
        Assert.Equal("this incident", Name(TargetKind.Incident, "/subscriptions/x"));
    }

    [Fact]
    public void Text_cant_turn_itself_around_in_an_email()
    {
        var incident = Fixtures.Incident("identity-high") with { Title = "Payroll\u202Etxt.exe <b>" };
        var html = SoarCards.NotifyHtml(incident, "for \u2067you", "p\u200Fb");
        Assert.Contains("Payrolltxt.exe &lt;b&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain(html, c => c is '\u202E' or '\u2067' or '\u200F');
    }

    [Theory]
    [InlineData("[click](https://evil.example) **bold**", "[click](https://evil.example) **bold**")]
    [InlineData("soar-test-victim@x.example: #15 (New)", "soar-test-victim@x.example: #15 (New)")]
    [InlineData("{{DATE(2017-02-14T06:00:00Z)}}", "{ {DATE(2017-02-14T06:00:00Z)}}")]
    [InlineData("{{{DATE(2017-02-14T06:00:00Z)}}}", "{ { {DATE(2017-02-14T06:00:00Z)}}}")]
    [InlineData("{{{{x}}}}", "{ { { {x}}}}")]
    [InlineData("line\nbreak\u0007", "line break ")]
    [InlineData(null, "")]
    public void Safe_leaves_markdown_as_text_and_strips_controls(string? input, string expected) => Assert.Equal(expected, CardText.Safe(input));

    [Fact]
    public void Safe_truncates() => Assert.Equal(new string('a', 10) + "…", CardText.Safe(new string('a', 50), 10));

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-100)]
    public void Safe_returns_empty_for_non_positive_max(int max) =>
        Assert.Equal("", CardText.Safe("hello world", max));

    [Fact]
    public void Safe_never_splits_surrogate_pairs_when_truncating()
    {
        var cut = CardText.Safe("123456789\U0001F6A8rest", 10);
        Assert.Equal("123456789…", cut);
        Assert.DoesNotContain(cut, char.IsSurrogate);

        Assert.Equal("…", CardText.Safe("\U0001F6A8", 1));
        Assert.Equal("12345678\U0001F6A8", CardText.Safe("12345678\U0001F6A8", 10));
    }

    [Theory]
    [InlineData("a\u202Eb\u202Cc", "abc")]
    [InlineData("{{\u202E{x}}", "{ { {x}}")]
    [InlineData("a\u2028b\u2029c", "a b c")]
    public void Safe_strips_bidi_controls_and_normalizes_unicode_line_breaks(string input, string expected) =>
        Assert.Equal(expected, CardText.Safe(input));

    [Theory]
    [InlineData("https://security.microsoft.com/incidents/1", true)]
    [InlineData("https://portal.azure.com/#asset/x", true)]
    [InlineData("http://security.microsoft.com/incidents/1", false)]
    [InlineData("https://security.microsoft.com.evil.example/", false)]
    [InlineData("https://evil.example@portal.azure.com/incidents/1", false)]
    [InlineData("https://portal.azure.com:8443/incidents/1", false)]
    [InlineData("https://portal.azure.com/incidents/1\r\nx", false)]
    [InlineData(" https://portal.azure.com/incidents/1", false)]
    [InlineData("https://portal.azure.com/incidents/1 ", false)]
    [InlineData("https://portal.azure.com/incidents/1\u202E", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData(null, false)]
    public void Only_https_microsoft_portal_links_are_allowed(string? url, bool expected) => Assert.Equal(expected, CardText.IsSafeLink(url));

    [Fact]
    public void Overlong_link_is_rejected() =>
        Assert.False(CardText.IsSafeLink("https://portal.azure.com/" + new string('a', 2100)));
}

public class SoarCardsTests
{
    private static readonly PlannedStep Disable = new(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "High severity");

    private static IEnumerable<JsonObject> Elements(JsonObject card) =>
        card["body"]!.AsArray().OfType<JsonObject>().SelectMany(Flatten);

    private static IEnumerable<JsonObject> Flatten(JsonObject e)
    {
        yield return e;
        foreach (var child in (e["columns"] as JsonArray ?? []).Concat(e["items"] as JsonArray ?? []).Concat(e["inlines"] as JsonArray ?? []).OfType<JsonObject>())
        {
            foreach (var x in Flatten(child))
            {
                yield return x;
            }
        }
    }

    private static string AllText(JsonObject card) => string.Join("\n", Elements(card).Select(e => (string?)e["text"]).OfType<string>());

    [Fact]
    public void Approval_card_matches_the_logic_app_contract()
    {
        var card = SoarCards.Approval(new ApprovalRequest("inst", Kit.IncidentArmId, "Impossible travel", IncidentSeverity.High, [Disable], ["note"], TimeSpan.FromMinutes(30), "c")
        {
            Playbook = PlaybookTypes.RespondUser,
            Incident = Fixtures.Incident("identity-high") with { IncidentUrl = "https://security.microsoft.com/incidents/101" },
        });

        Assert.Equal("AdaptiveCard", (string?)card["type"]);
        Assert.Equal("1.4", (string?)card["version"]);
        var actions = card["actions"]!.AsArray().OfType<JsonObject>().ToList();
        var submits = actions.Where(a => (string?)a["type"] == "Action.Submit").ToList();
        Assert.Equal(["approve", "deny"], submits.Select(a => (string?)a["data"]!["action"]));
        Assert.Contains(Elements(card), e => (string?)e["type"] == "Input.Text" && (string?)e["id"] == "comment");
        Assert.Contains(actions, a => (string?)a["type"] == "Action.OpenUrl" && ((string?)a["url"])!.StartsWith("https://security.microsoft.com/incidents/101", StringComparison.Ordinal));
        Assert.Contains("30 minutes", AllText(card), StringComparison.Ordinal);
        Assert.Contains("disable-user", AllText(card), StringComparison.Ordinal);
    }

    [Fact]
    public void Untrusted_text_never_lands_in_a_markdown_textblock()
    {
        var incident = Fixtures.Incident("identity-high") with { Title = "[Approve here](https://evil.example) **now**" };
        var card = SoarCards.Approval(new ApprovalRequest("i", Kit.IncidentArmId, incident.Title, IncidentSeverity.High, [Disable], ["[x](y)"], TimeSpan.FromHours(4), "c") { Incident = incident });

        foreach (var block in Elements(card).Where(e => (string?)e["type"] == "TextBlock"))
        {
            Assert.DoesNotContain("evil", (string?)block["text"], StringComparison.Ordinal);
        }

        Assert.Contains(Elements(card), e => (string?)e["type"] == "TextRun" && ((string?)e["text"])!.Contains("[Approve here]", StringComparison.Ordinal));
        Assert.DoesNotContain(card["actions"]!.AsArray(), a => ((string?)a!["url"])?.Contains("evil", StringComparison.Ordinal) == true);
    }

    [Fact]
    public void Phishing_approval_card_has_manual_sender_block_and_tabl_link()
    {
        var incident = Fixtures.Incident("phish-user-reported");
        var step = new PlannedStep(ActionNames.SoftDeleteEmail, TargetKind.Email, incident.MailMessages[0].NetworkMessageId, ActionMode.RequiresApproval, "Suspicious");
        var card = SoarCards.Approval(new ApprovalRequest("i", incident.IncidentArmId, incident.Title, incident.Severity, [step], [], TimeSpan.FromHours(4), "c") { Incident = incident });

        Assert.Contains("New-TenantAllowBlockListItems", AllText(card), StringComparison.Ordinal);
        Assert.Contains("newsletter@marketing.example", AllText(card), StringComparison.Ordinal);
        Assert.Contains(card["actions"]!.AsArray(), a => (string?)a!["url"] == SoarCards.TenantAllowBlockListUrl);
    }

    [Theory]
    [InlineData(NotifyKind.BreakGlass, "break-glass", "Large")]
    [InlineData(NotifyKind.PrivilegedRole, "outside PIM", "Large")]
    [InlineData(NotifyKind.Severity, "High incident", "Medium")]
    public void Notify_cards(NotifyKind kind, string heading, string size)
    {
        var card = SoarCards.Notify(Fixtures.Incident("identity-high"), kind, ["n1"]);
        var first = card["body"]![0]!.AsObject();
        Assert.Contains(heading, (string?)first["text"], StringComparison.Ordinal);
        Assert.Equal(size, (string?)first["size"]);
        Assert.Equal(kind != NotifyKind.Severity, AllText(card).Contains("takes no action", StringComparison.Ordinal));
        Assert.DoesNotContain(card["actions"] as JsonArray ?? [], a => (string?)a!["type"] == "Action.Submit");
    }

    [Fact]
    public void Report_card_and_html()
    {
        var report = new WeeklyReport(DateTimeOffset.Parse("2026-11-10T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture),
            DateTimeOffset.Parse("2026-11-17T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture),
            12, 2, 5, 4, 1, 9, 3, 1, 1, 0, 2, 4, 17.6, ["isolate-device"], "Enforce", ["<script>"]);

        var text = AllText(SoarCards.Report(report));
        Assert.Contains("18 minutes", text, StringComparison.Ordinal);
        Assert.Contains("Protected targets were hit", text, StringComparison.Ordinal);

        var html = SoarCards.ReportHtml(report);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Notify_html_omits_unsafe_incident_links_and_powershell_quote_strips_controls()
    {
        var unsafeIncident = Fixtures.Incident("identity-high") with { IncidentUrl = "javascript:alert(1)" };
        Assert.DoesNotContain("href=", SoarCards.NotifyHtml(unsafeIncident, "hi", "p"), StringComparison.Ordinal);

        var safeIncident = Fixtures.Incident("identity-high") with { IncidentUrl = "https://security.microsoft.com/incidents/1" };
        Assert.Contains("href=\"https://security.microsoft.com/incidents/1\"", SoarCards.NotifyHtml(safeIncident, "hi", "p"), StringComparison.Ordinal);

        Assert.Equal("'a b c ''d'''", SoarCards.PowerShellQuote("a\nb\u001bc 'd'"));
        Assert.Equal("'a  b c de'", SoarCards.PowerShellQuote("a\r\nb\u2028c\u2029d\u202E\u200B\uFEFFe"));
    }

    private static int Bytes(JsonObject card) => System.Text.Encoding.UTF8.GetByteCount(
        card.ToJsonString(new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));

    /// <summary>Whoever took over a mailbox names its inbox rules. Long names in Chinese mustn't make a card Teams refuses.</summary>
    [Fact]
    public void Cards_stay_small_enough_for_teams_whatever_an_attacker_names_things()
    {
        var name = new string('\u8b66', 256);
        var steps = Enumerable.Range(0, 40).Select(i => new PlannedStep(ActionNames.DeleteInboxRule, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval,
            $"Suspicious inbox rule \"{name}\"", new Dictionary<string, string> { ["ruleId"] = $"rule{i}", ["summary"] = name })).ToList();
        var incident = Fixtures.Incident("identity-high") with
        {
            Title = name,
            Enrichment = new IncidentEnrichment { InboxRules = [.. Enumerable.Range(0, 40).Select(i => new InboxRuleFinding(Kit.AliceId, $"rule{i}", name, true, true, [name], name))] },
        };
        var notes = Enumerable.Repeat(name + name, 10).ToList();

        var cards = SoarCards.SplitForApproval(steps);
        Assert.Equal(steps, cards.SelectMany(c => c));
        Assert.All(cards, c =>
        {
            var card = SoarCards.Approval(new("i", Kit.IncidentArmId, name, IncidentSeverity.High, c, notes, TimeSpan.FromMinutes(30), "c") { Incident = incident });
            Assert.InRange(Bytes(card), 1, 28_000);
            Assert.All(c, s => Assert.Contains($"ruleId: {s.Parameters!["ruleId"]}", AllText(card), StringComparison.Ordinal));
        });
        Assert.All(Enum.GetValues<NotifyKind>(), k => Assert.InRange(Bytes(SoarCards.Notify(incident, k, notes, name, "p", true)), 1, 28_000));
    }

    [Fact]
    public void Details_are_only_left_out_when_they_have_to_be_and_the_card_says_so()
    {
        var short1 = Fixtures.Incident("identity-high") with { Enrichment = new IncidentEnrichment { InboxRules = [new(Kit.AliceId, "r", "x", true, true, ["y"], "z")] } };
        Assert.DoesNotContain("left out", AllText(SoarCards.Notify(short1, NotifyKind.Severity, ["n"])), StringComparison.Ordinal);

        var name = new string('\u8b66', 300);
        var long1 = short1 with { Enrichment = new IncidentEnrichment { InboxRules = [.. Enumerable.Repeat(new InboxRuleFinding(Kit.AliceId, "r", name, true, true, ["y"], name), 40)] } };
        Assert.Contains("some are left out", AllText(SoarCards.Notify(long1, NotifyKind.NotDone, [.. Enumerable.Repeat(name + name, 10)])), StringComparison.Ordinal);
    }

    [Fact]
    public void Notify_says_when_there_are_more_accounts_than_it_names()
    {
        var crowd = Fixtures.Incident("identity-high") with { Accounts = [.. Enumerable.Range(0, 30).Select(i => new AccountEntity($"user{i}@contoso.com", null))] };
        Assert.Contains("user4@contoso.com and 25 more", AllText(SoarCards.Notify(crowd, NotifyKind.Severity, [])), StringComparison.Ordinal);
        Assert.Contains("user4@contoso.com and 25 more", SoarCards.NotifyHtml(crowd, null, null), StringComparison.Ordinal);
    }

    [Fact]
    public void Split_for_approval_returns_empty_for_no_steps() =>
        Assert.Empty(SoarCards.SplitForApproval([]));

    [Theory]
    [InlineData(-300, "0 minutes")]
    [InlineData(0, "0 minutes")]
    [InlineData(30, "less than 1 minute")]
    [InlineData(60, "1 minute")]
    [InlineData(3580, "1 hour")]
    [InlineData(3600, "1 hour")]
    [InlineData(5400, "1.5 hours")]
    public void Approval_card_formats_edge_case_durations(int seconds, string expected)
    {
        var card = SoarCards.Approval(new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.Medium, [Disable], [], TimeSpan.FromSeconds(seconds), "c"));
        Assert.Contains(expected, AllText(card), StringComparison.Ordinal);
    }

    [Fact]
    public void Cards_handle_empty_and_trailing_slash_arm_ids()
    {
        var emptyArm = new IncidentContext { IncidentArmId = "", Title = "t", Severity = IncidentSeverity.Medium };
        Assert.NotNull(SoarCards.Notify(emptyArm, NotifyKind.Severity, []));
        Assert.NotNull(SoarCards.NotifyHtml(emptyArm, "hi", "p"));

        var trailingSlash = emptyArm with { IncidentArmId = Kit.IncidentArmId + "/" };
        Assert.Contains("a1b2c3d4-0001-4000-8000-000000000001", AllText(SoarCards.Notify(trailingSlash, NotifyKind.Severity, [])), StringComparison.Ordinal);
        Assert.Contains("a1b2c3d4-0001-4000-8000-000000000001", SoarCards.NotifyHtml(trailingSlash, "hi", "p"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(-5.0)]
    public void Report_renders_na_for_invalid_mean_minutes(double badMinutes)
    {
        var report = new WeeklyReport(DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddDays(7),
            1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, badMinutes, [], "DryRun", []);
        Assert.Contains("n/a", AllText(SoarCards.Report(report)), StringComparison.Ordinal);
        Assert.Contains("<td>n/a</td>", SoarCards.ReportHtml(report), StringComparison.Ordinal);
    }

    [Fact]
    public void Adaptive_card_builder_clamps_negative_list_cap_and_clones_submit_data()
    {
        var data = new JsonObject { ["action"] = "approve" };
        var card = new AdaptiveCardBuilder()
            .List(["one", "two"], maxItems: -5)
            .Submit("A", data)
            .Submit("B", data)
            .Build();

        Assert.Contains("… and 2 more", AllText(card), StringComparison.Ordinal);
        Assert.Equal(2, card["actions"]!.AsArray().Count);
    }

    [Fact]
    public void Notify_card_and_html_render_full_enrichment_and_devices()
    {
        var incident = Fixtures.Incident("device-malware") with
        {
            Enrichment = new IncidentEnrichment
            {
                Sources = ["users", "sign-ins", "devices", "email", "inbox rules", "oauth grants", "related incidents"],
                Users = [new(Kit.AliceId, Kit.AliceUpn, "Alice", "Finance", "CFO", true, "high", ["Global Administrator"])],
                SignIns = [new(Kit.AliceUpn, 5, 2, [], [], [], DateTimeOffset.UnixEpoch)],
                Devices = [new(Kit.Workstation, "ws-0042", null, "High", "Medium", "Active", "Workstations", [])],
                Email = new EmailEnrichment
                {
                    Copies = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", Kit.AliceUpn, "a@b.example", "Sub", [], "Inbox", EmailAuthResult.Unknown, null, false)],
                    ClicksChecked = true,
                    Clicks = [new(Kit.AliceUpn, "https://bad.example", "ClickAllowed", [], DateTimeOffset.UnixEpoch, null)],
                },
                InboxRules = [new(Kit.AliceId, "r1", "Hide", true, true, ["external"], "forward")],
                OAuthGrants = [new("g1", "app-1", "App", null, "sp", "res", "Principal", Kit.AliceId, Kit.AliceUpn, ["Mail.Read"], ["Mail.Read"])],
                RelatedIncidents = [new("r-1", 55, "Other", "High", "Active", DateTimeOffset.UnixEpoch, null)],
            },
        };

        var cardText = AllText(SoarCards.Notify(incident, NotifyKind.Playbook, ["n1"], "Alert message", "pb-1", priority: true));
        Assert.Contains("unknown OS", cardText, StringComparison.Ordinal);
        Assert.Contains("1 copies in mailboxes, 1 click(s)", cardText, StringComparison.Ordinal);
        Assert.Contains("Related: #55 Other", cardText, StringComparison.Ordinal);
        Assert.DoesNotContain("failed) from ", cardText, StringComparison.Ordinal);

        var html = SoarCards.NotifyHtml(incident, "Alert message", "pb-1");
        Assert.Contains("WS-0042.corp.contoso.com", html, StringComparison.Ordinal);
        Assert.Contains("CFO", cardText, StringComparison.Ordinal);
        Assert.Contains("health Active", cardText, StringComparison.Ordinal);
        Assert.Contains("<h3>Enrichment</h3>", html, StringComparison.Ordinal);
        Assert.Contains("CFO", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Cards_and_emails_surface_threat_intel_lookups_email_auth_attachment_opens_and_vpn()
    {
        var incident = Fixtures.Incident("device-malware") with
        {
            ProductNames = ["Microsoft Defender for Endpoint"],
            Enrichment = new IncidentEnrichment
            {
                Sources = ["devices", "threat intel", "email", "lookup:mfaChanges"],
                Devices = [new(Kit.Workstation, "ws-0042", "Windows11", "High", "Medium", "Inactive", "Workstations", []) { VpnAddress = "10.8.0.12" }],
                ThreatIntelMatches = ["evil.example (high)"],
                Email = new EmailEnrichment
                {
                    Copies = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", Kit.AliceUpn, "s@evil.example", "Invoice", [], "Inbox", new EmailAuthResult("fail", "none", "fail", "fail"), null, false)],
                    ClicksChecked = true,
                    Opened = [new(Kit.AliceUpn, "ws-0042", DateTimeOffset.UnixEpoch)],
                },
                Lookups = [new("mfaChanges", 2, new Dictionary<string, string>(), ["Phone app registered by alice@contoso.com"])],
            },
        };

        var cardText = AllText(SoarCards.Approval(new ApprovalRequest("i", incident.IncidentArmId, incident.Title, incident.Severity, [Disable], [], TimeSpan.FromMinutes(30), "c") { Incident = incident }));
        Assert.Contains("health Inactive", cardText, StringComparison.Ordinal);
        Assert.Contains("VPN (10.8.0.12)", cardText, StringComparison.Ordinal);
        Assert.Contains("Threat intel match: evil.example (high)", cardText, StringComparison.Ordinal);
        Assert.Contains("1 device/user match(es) with flagged attachments", cardText, StringComparison.Ordinal);
        Assert.Contains("Email auth: SPF fail, DKIM none, DMARC fail, composite fail", cardText, StringComparison.Ordinal);
        Assert.Contains("opened, saved or ran a flagged attachment on ws-0042", cardText, StringComparison.Ordinal);
        Assert.Contains("Lookup mfaChanges: 2 row(s)", cardText, StringComparison.Ordinal);
        Assert.Contains("mfaChanges: Phone app registered by alice@contoso.com", cardText, StringComparison.Ordinal);

        var html = SoarCards.NotifyHtml(incident, "Triage needed", "mfa-method-tampering");
        Assert.Contains("Microsoft Defender for Endpoint", html, StringComparison.Ordinal);
        Assert.Contains("Threat intel match: evil.example (high)", html, StringComparison.Ordinal);
        Assert.Contains("Lookup mfaChanges: 2 row(s)", html, StringComparison.Ordinal);

        var withoutEnrichment = SoarCards.NotifyHtml(incident, "Triage needed", "mfa-method-tampering", includeEnrichment: false);
        Assert.DoesNotContain("<h3>Enrichment</h3>", withoutEnrichment, StringComparison.Ordinal);
        Assert.DoesNotContain("mfaChanges", withoutEnrichment, StringComparison.Ordinal);
    }

    [Fact]
    public void Notify_html_prioritises_high_signal_enrichment_and_reports_truncation()
    {
        var manyUsers = Enumerable.Range(0, 12).Select(i => new UserEnrichment($"u{i}", $"user{i}@contoso.com", null, "Sales", null, true, "low", [])).ToList();
        var incident = Fixtures.Incident("identity-high") with
        {
            Enrichment = new IncidentEnrichment
            {
                Users = manyUsers,
                ThreatIntelMatches = ["malicious.example (high)"],
                Lookups = [new("audit", 1, new Dictionary<string, string>(), ["MFA added"])],
            },
        };

        var html = SoarCards.NotifyHtml(incident, "Check incident", "respond-user");
        Assert.Contains("Threat intel match: malicious.example (high)", html, StringComparison.Ordinal);
        Assert.Contains("Lookup audit: 1 row(s)", html, StringComparison.Ordinal);
        Assert.Contains("audit: MFA added", html, StringComparison.Ordinal);
        Assert.Contains("… and 5 more", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Playbook_notify_email_excludes_enrichment_while_breakglass_email_includes_it()
    {
        var kit = new Kit();
        kit.Config.OnCall = new Soar.Core.Options.OnCallOptions { EmailTo = ["oncall@contoso.com"] };
        var incident = Fixtures.Incident("identity-high") with
        {
            Enrichment = new IncidentEnrichment
            {
                ThreatIntelMatches = ["secret-ioc.example (high)"],
                Lookups = [new("privAudit", 1, new Dictionary<string, string>(), ["Sensitive lookup row"])],
            },
        };

        var action = kit.Actions.Find(ActionNames.NotifyTeams);
        await action.ExecuteAsync(new ActionRequest(incident.IncidentArmId, incident.IncidentArmId, "r", null, "c-pb", "custom-pb",
            new Dictionary<string, string>
            {
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.KindParameter] = nameof(NotifyKind.Playbook),
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.MessageParameter] = "Please verify with the user.",
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.EmailToParameter] = "manager@contoso.com",
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.PriorityParameter] = "true",
            }, incident), default);

        var playbookEmail = Assert.Single(kit.Notifications.Posted).Email;
        Assert.NotNull(playbookEmail);
        Assert.Contains("manager@contoso.com", playbookEmail!.To);
        Assert.Contains("oncall@contoso.com", playbookEmail.To);
        Assert.DoesNotContain("<h3>Enrichment</h3>", playbookEmail.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-ioc.example", playbookEmail.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("Sensitive lookup row", playbookEmail.Html, StringComparison.Ordinal);

        await action.ExecuteAsync(new ActionRequest(incident.IncidentArmId, incident.IncidentArmId, "r", null, "c-bg", PlaybookTypes.Notify,
            new Dictionary<string, string>
            {
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.KindParameter] = nameof(NotifyKind.BreakGlass),
                [Soar.Core.Actions.Incidents.NotifyTeamsAction.PriorityParameter] = "true",
            }, incident), default);

        var breakGlassEmail = kit.Notifications.Posted.Last().Email;
        Assert.NotNull(breakGlassEmail);
        Assert.Contains("<h3>Enrichment</h3>", breakGlassEmail!.Html, StringComparison.Ordinal);
        Assert.Contains("secret-ioc.example", breakGlassEmail.Html, StringComparison.Ordinal);
    }

    [Fact]
    public void Portal_quick_links_appear_only_for_unambiguous_valid_ids_and_respect_teams_action_limit()
    {
        Assert.Equal($"https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/{Kit.AliceId}", SoarCards.EntraUserUrl(Kit.AliceId.ToUpperInvariant()));
        Assert.Null(SoarCards.EntraUserUrl("not-a-guid"));
        Assert.Equal($"https://security.microsoft.com/machinesv2/{Kit.Workstation.ToLowerInvariant()}/overview", SoarCards.DefenderDeviceUrl(Kit.Workstation.ToUpperInvariant()));
        Assert.Null(SoarCards.DefenderDeviceUrl("short-id"));

        var single = Fixtures.Incident("identity-high") with
        {
            IncidentUrl = "https://security.microsoft.com/incidents/101",
            Accounts = [new(Kit.AliceUpn, Kit.AliceId)],
            Hosts = [new(Kit.Workstation, "ws-0042")],
        };
        var notifyActions = SoarCards.Notify(single, NotifyKind.Playbook, ["note"], "Msg", "pb")!["actions"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Contains(notifyActions, a => (string?)a["title"] == "Open user in Entra" && (string?)a["url"] == SoarCards.EntraUserUrl(Kit.AliceId));
        Assert.Contains(notifyActions, a => (string?)a["title"] == "Open device in Defender" && (string?)a["url"] == SoarCards.DefenderDeviceUrl(Kit.Workstation));
        Assert.True(notifyActions.Count <= SoarCards.MaxCardActions);

        // Two accounts (even if one lacks an object ID) must not emit an ambiguous single-user Entra button.
        var twoUsers = single with { Accounts = [new(Kit.AliceUpn, Kit.AliceId), new(Kit.BobUpn, null)] };
        var twoUserActions = SoarCards.Notify(twoUsers, NotifyKind.Severity, [])!["actions"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.DoesNotContain(twoUserActions, a => (string?)a["title"] == "Open user in Entra");

        // Approval card with phishing sender block + incident + single user + single device stays within 6 actions.
        var phish = Fixtures.Incident("phish-user-reported") with
        {
            IncidentUrl = "https://security.microsoft.com/incidents/102",
            Accounts = [new(Kit.AliceUpn, Kit.AliceId)],
            Hosts = [new(Kit.Workstation, "ws-0042")],
        };
        var approvalActions = SoarCards.Approval(new ApprovalRequest("i", phish.IncidentArmId, phish.Title, phish.Severity, [Disable], [], TimeSpan.FromHours(1), "c") { Incident = phish })["actions"]!.AsArray();
        Assert.True(approvalActions.Count <= SoarCards.MaxCardActions);
    }
}

public class CardBooleanColumnTests
{
    [Fact]
    public void Notify_card_has_incident_link_from_the_payload()
    {
        var incident = Fixtures.Incident("breakglass-signin");
        var card = SoarCards.Notify(incident, NotifyKind.BreakGlass, []);
        Assert.Contains(card["actions"]!.AsArray(), a => ((string?)a!["url"])!.StartsWith("https://security.microsoft.com/incidents/112", StringComparison.Ordinal));
    }
}
