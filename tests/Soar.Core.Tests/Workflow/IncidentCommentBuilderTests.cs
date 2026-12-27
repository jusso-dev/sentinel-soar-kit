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
        var plan = new ResponsePlan("respond-user", [Step], ["note <b>"]);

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
}
