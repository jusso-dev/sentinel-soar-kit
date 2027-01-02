using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

public class IncidentCommentBuilderTests
{
    private static readonly PlannedStep Step = new(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "r");

    [Fact]
    public void Html_encodes_values_from_the_incident()
    {
        var incident = Fixtures.Incident("identity-high") with { RejectedEntities = ["<script>alert(1)</script>"] };
        var plan = new ResponsePlan("respond-user", [Step], ["note \u202E<b>"]);

        var html = IncidentCommentBuilder.Build(incident, plan, SoarMode.Enforce, [new(Step, ActionResult.Succeeded("ok <img>"))], "c1");

        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<img>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("note &lt;b&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Long_comments_are_truncated()
    {
        var incident = Fixtures.Incident("identity-high");
        var notes = Enumerable.Repeat(new string('x', 1000), 100).ToList();
        var html = IncidentCommentBuilder.Build(incident, new ResponsePlan("respond-user", [], notes), SoarMode.Enforce, [], "c1");
        Assert.True(html.Length <= IncidentCommentBuilder.MaxCommentLength);
        Assert.EndsWith("(truncated)", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Html_truncation_never_cuts_mid_tag_entity_or_surrogate_pair()
    {
        var withTag = "<p>hello</p><li>item</li>extra text to exceed max";
        var cutTag = IncidentCommentBuilder.TruncateHtml(withTag, 27);
        Assert.Equal("<p>hello</p>… (truncated)", cutTag);

        var withEntity = "<p>1234567890&amp;more text to exceed max</p>";
        var cutEntity = IncidentCommentBuilder.TruncateHtml(withEntity, 29);
        Assert.Equal("<p>1234567890… (truncated)", cutEntity);

        var withEmoji = "<p>123456789\U0001F6A8rest of text to exceed max</p>";
        var cutEmoji = IncidentCommentBuilder.TruncateHtml(withEmoji, 26);
        Assert.Equal("<p>123456789… (truncated)", cutEmoji);
    }

    [Fact]
    public void Tags_follow_the_design()
    {
        var tags = IncidentCommentBuilder.Tags(SoarMode.Enforce,
        [
            new(Step, ActionResult.Succeeded("ok"), "Approver@Contoso.com"),
            new(Step, ActionResult.Failed("boom", "HttpRequestException")),
            new(Step, ActionResult.Skipped("no", GuardCodes.Protected)),
            new(Step, ActionResult.Skipped("no code")),
            new(Step, new ActionResult(ActionStatus.Duplicate, "dup")),
        ]);

        Assert.Equal(["soar-actioned", "soar-approved-by:approver@contoso.com", "soar-failed", "soar-skipped:protected"], tags);
    }

    [Fact]
    public void A_teams_card_alone_is_not_actioned()
    {
        var notify = new PlannedStep(ActionNames.NotifyTeams, TargetKind.Incident, Kit.IncidentArmId, ActionMode.Notify, "Severity");
        var skipped = new PlannedStep(ActionNames.IsolateDevice, TargetKind.Device, "m1", ActionMode.Auto, "r");

        var tags = IncidentCommentBuilder.Tags(SoarMode.ApprovalOnly,
            [new(notify, ActionResult.Succeeded("Teams card posted")), new(skipped, ActionResult.Skipped("no machine id"))]);

        Assert.Empty(tags);
    }

    [Fact]
    public void Dry_run_is_tagged() =>
        Assert.Equal(["soar-dryrun"], IncidentCommentBuilder.Tags(SoarMode.DryRun, [new(Step, ActionResult.DryRun("would"))]));

    [Theory]
    [InlineData(0, "")]
    [InlineData(-10, "")]
    [InlineData(5, "… (tr")]
    [InlineData(13, "… (truncated)")]
    public void Truncate_html_honours_small_and_non_positive_limits(int maxLength, string expected)
    {
        var result = IncidentCommentBuilder.TruncateHtml("<p>hello world and more</p>", maxLength);
        Assert.Equal(expected, result);
        Assert.True(result.Length <= Math.Max(0, maxLength));
    }

    [Fact]
    public void Tags_sanitizes_control_chars_whitespace_and_overlong_segments()
    {
        var longUpn = new string('a', 120) + "@contoso.com";
        var tags = IncidentCommentBuilder.Tags(SoarMode.Enforce,
        [
            new(Step, ActionResult.Succeeded("ok"), "   "),
            new(Step, ActionResult.Succeeded("ok"), "\r\n\u0007"),
            new(Step, ActionResult.Succeeded("ok"), "  Approver@Contoso.com\r\n"),
            new(Step, ActionResult.Succeeded("ok"), "first\nsecond\tthird"),
            new(Step, ActionResult.Succeeded("ok"), longUpn),
            new(Step, ActionResult.Skipped("s", "   ")),
            new(Step, ActionResult.Skipped("s", "\t\u0007")),
            new(Step, ActionResult.Skipped("s", "  bad\ncode\u0007 ")),
        ]);

        Assert.Contains("soar-actioned", tags);
        Assert.Contains("soar-approved-by:approver@contoso.com", tags);
        Assert.Contains("soar-approved-by:first-second-third", tags);
        Assert.Contains("soar-skipped:bad-code", tags);
        Assert.DoesNotContain(tags, t => t is "soar-approved-by:" or "soar-skipped:");
        Assert.All(tags, t =>
        {
            Assert.True(t.Length <= 100);
            Assert.DoesNotContain(t, c => char.IsControl(c) || char.IsWhiteSpace(c));
        });
    }

    [Fact]
    public void Build_omits_blank_approved_by_and_encodes_enrichment()
    {
        var incident = Fixtures.Incident("identity-high") with
        {
            Enrichment = new IncidentEnrichment
            {
                Sources = ["users", "devices", "email"],
                Users = [new(Kit.AliceId, null!, null, null, null, false, null, [])],
                Devices = [new(Kit.Workstation, null, null, null, null, null, null, [])],
                Email = new EmailEnrichment
                {
                    ClicksChecked = true,
                    Copies = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", Kit.AliceUpn, null, null, [], null, null!, null, false)],
                },
            },
        };
        var html = IncidentCommentBuilder.Build(incident, new ResponsePlan("respond-user", [Step], []), SoarMode.Enforce,
            [new(Step, ActionResult.Succeeded("ok"), "   ")], "c1");

        Assert.DoesNotContain("Approved by", html, StringComparison.Ordinal);
        Assert.Contains(Kit.AliceId, html, StringComparison.Ordinal);
        Assert.Contains("unknown OS", html, StringComparison.Ordinal);

        var withAuth = incident with
        {
            Enrichment = incident.Enrichment! with
            {
                Email = new EmailEnrichment
                {
                    ClicksChecked = true,
                    Copies = [new("73ca4154-58d8-43d0-a890-08dc18c52e6d", Kit.AliceUpn, "s@x.example", "Sub", [], "Inbox", new EmailAuthResult("pass", "pass", "fail", "fail"), null, false)],
                    Clicks = [new(Kit.AliceUpn, "https://bad.example", "ClickAllowed", ["Phish"], DateTimeOffset.UnixEpoch, null)],
                },
            },
        };
        var authHtml = IncidentCommentBuilder.Build(withAuth, new ResponsePlan("respond-email", [], []), SoarMode.Enforce, [], "c2");
        Assert.Contains("Authentication: SPF pass, DKIM pass, DMARC fail, composite fail", authHtml, StringComparison.Ordinal);
        Assert.Contains("reached https://bad.example", authHtml, StringComparison.Ordinal);
        Assert.Equal("<p>short</p>", IncidentCommentBuilder.TruncateHtml("<p>short</p>", 50));
    }

    [Fact]
    public void Build_includes_action_summary_counts_vpn_and_validated_portal_quick_links()
    {
        var incident = Fixtures.Incident("device-malware") with
        {
            Accounts = [new("alice <script>@contoso.com", Kit.AliceId), new("bob@contoso.com", "not-a-guid")],
            Hosts = [new(Kit.Workstation, "ws-0042"), new("bad-id", "ws-bad")],
            Enrichment = new IncidentEnrichment
            {
                Sources = ["devices"],
                Devices = [new(Kit.Workstation, "ws-0042", "Windows11", "High", "Medium", "Active", "Workstations", []) { VpnAddress = "10.8.0.12" }],
            },
        };
        var isolate = new PlannedStep(ActionNames.IsolateDevice, TargetKind.Device, Kit.Workstation, ActionMode.RequiresApproval, "r");
        var outcomes = new StepOutcome[]
        {
            new(Step, ActionResult.Succeeded("ok")),
            new(isolate, ActionResult.Failed("timeout", "Timeout")),
            new(Step, ActionResult.Skipped("protected", GuardCodes.Protected)),
        };

        var html = IncidentCommentBuilder.Build(incident, new ResponsePlan("ransomware", [Step, isolate], []), SoarMode.Enforce, outcomes, "c3");

        Assert.Contains("<p><b>Actions</b> (1 succeeded, 1 failed, 1 skipped)</p>", html, StringComparison.Ordinal);
        Assert.Contains("VPN 10.8.0.12", html, StringComparison.Ordinal);
        Assert.Contains($"<a href=\"{Soar.Core.Cards.SoarCards.EntraUserUrl(Kit.AliceId)}\">alice &lt;script&gt;@contoso.com (Entra)</a>", html, StringComparison.Ordinal);
        Assert.Contains($"<a href=\"{Soar.Core.Cards.SoarCards.DefenderDeviceUrl(Kit.Workstation)}\">ws-0042 (Defender)</a>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-guid", html, StringComparison.Ordinal);
        Assert.DoesNotContain("bad-id", html, StringComparison.Ordinal);
    }
}
