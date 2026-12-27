using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Cards;

public class CardTextTests
{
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
    [InlineData("https://security.microsoft.com/incidents/1", true)]
    [InlineData("https://portal.azure.com/#asset/x", true)]
    [InlineData("http://security.microsoft.com/incidents/1", false)]
    [InlineData("https://security.microsoft.com.evil.example/", false)]
    [InlineData("https://evil.example@portal.azure.com/incidents/1", false)]
    [InlineData("https://portal.azure.com:8443/incidents/1", false)]
    [InlineData("https://portal.azure.com/incidents/1\r\nx", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData(null, false)]
    public void Only_https_microsoft_portal_links_are_allowed(string? url, bool expected) => Assert.Equal(expected, CardText.IsSafeLink(url));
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
