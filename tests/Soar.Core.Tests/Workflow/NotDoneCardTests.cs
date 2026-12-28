using Soar.Core.Actions.Incidents;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

public class NotDoneCardTests
{
    private static PlannedStep Step(string action, string target = Kit.AliceUpn) => new(action, TargetKind.User, target, ActionMode.Auto, "Because");

    private static StepOutcome Skipped(string code, string action = ActionNames.RevokeSessions, bool notRun = false) =>
        new(Step(action), ActionResult.Skipped("why", code), NotRun: notRun);

    private static IReadOnlyDictionary<string, string>? For(IReadOnlyList<StepOutcome> outcomes, string playbook = PlaybookTypes.RespondUser, string correlation = "c") =>
        NotDoneCard.For(new WorkflowInput(Fixtures.Incident("identity-high"), playbook, correlation), outcomes, TimeSpan.FromMinutes(30))?.Parameters;

    // Each of these left things as somebody meant them to be, or was already so.
    [Theory]
    [InlineData(GuardCodes.NotFound)]
    [InlineData(GuardCodes.InvalidTarget)]
    [InlineData(GuardCodes.Allowlisted)]
    [InlineData(GuardCodes.AlreadySet)]
    [InlineData(GuardCodes.AlreadyPending)]
    [InlineData(GuardCodes.IncidentChanged)]
    public void Skips_that_need_nobody_post_no_card(string code) => Assert.Null(For([Skipped(code)]));

    [Fact]
    public void Done_dry_run_switched_off_and_denied_post_no_card() =>
        Assert.Null(For(
        [
            new(Step(ActionNames.RevokeSessions), ActionResult.Succeeded("ok")),
            new(Step(ActionNames.RevokeSessions), ActionResult.DryRun("would")),
            new(Step(ActionNames.RevokeSessions), ActionResult.Disabled("off")),
            Skipped(GuardCodes.Denied, notRun: true),
        ]));

    [Theory]
    [InlineData(ActionNames.TagIncident)]
    [InlineData(ActionNames.AssignIncident)]
    [InlineData(ActionNames.NotifyTeams)]
    [InlineData(ActionNames.CloseIncident)]
    public void Housekeeping_that_fails_posts_no_card(string action) =>
        Assert.Null(For([new(Step(action), ActionResult.Failed("boom", "x")), Skipped(GuardCodes.TimedOut, action, notRun: true)]));

    /// <summary>The usual advice, to do it in the portal, would take the sign-in page from everybody.</summary>
    [Fact]
    public void An_address_everybody_needs_is_reported_without_asking_anyone_to_block_it()
    {
        var card = For([Skipped(GuardCodes.SharedService, ActionNames.BlockIndicator)])!;
        Assert.Contains("Don't block it by hand", card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
        Assert.DoesNotContain("do it in the Defender", card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
        Assert.Contains("Not blocked: why", card[NotifyTeamsAction.NotesParameter], StringComparison.Ordinal);
    }

    /// <summary>An analyst has looked at it, so this can wait. The approver still has to hear that nothing happened.</summary>
    [Fact]
    public void An_approval_that_came_after_the_incident_was_closed_is_answered_without_urgency()
    {
        var closed = new StepOutcome(Step(ActionNames.DisableUser), ActionResult.Skipped("why", GuardCodes.IncidentClosed), Kit.ApproverUpn);
        var card = For([closed])!;
        Assert.Contains("closed as a false positive or benign", card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
        Assert.Contains("Incident closed: disable-user", card[NotifyTeamsAction.NotesParameter], StringComparison.Ordinal);
        Assert.Equal("false", card[NotifyTeamsAction.PriorityParameter]);
        Assert.Equal("true", For([closed, new(Step(ActionNames.RevokeSessions), ActionResult.Failed("boom", "x"))])![NotifyTeamsAction.PriorityParameter]);
    }

    [Theory]
    [InlineData(GuardCodes.GuardError)]
    [InlineData(GuardCodes.Misconfigured)]
    public void A_target_that_could_not_be_checked_is_not_done(string code)
    {
        var card = For([Skipped(code)])!;
        Assert.Equal(nameof(NotifyKind.NotDone), card[NotifyTeamsAction.KindParameter]);
        Assert.Contains("couldn't be checked", card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
        Assert.Contains("Not checked: why", card[NotifyTeamsAction.NotesParameter], StringComparison.Ordinal);
    }

    [Fact]
    public void One_card_covers_everything_with_protected_targets_first()
    {
        var card = For([Skipped(GuardCodes.TimedOut, ActionNames.DisableUser, notRun: true), new(Step(ActionNames.ConfirmCompromised), ActionResult.Failed("boom", "x")), Skipped(GuardCodes.Protected)])!;

        Assert.Equal(nameof(NotifyKind.ProtectedTarget), card[NotifyTeamsAction.KindParameter]);
        var lines = System.Text.Json.JsonSerializer.Deserialize<string[]>(card[NotifyTeamsAction.NotesParameter])!;
        Assert.Collection(lines,
            l => Assert.StartsWith("Protected: why revoke-sessions", l, StringComparison.Ordinal),
            l => Assert.StartsWith("Failed: boom confirm-compromised", l, StringComparison.Ordinal),
            l => Assert.StartsWith("disable-user", l, StringComparison.Ordinal));
        foreach (var part in new[] { "never acts on a protected", "tried and failed", "decided within 30 minutes" })
        {
            Assert.Contains(part, card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_long_list_is_cut_with_a_count_and_long_reasons_are_shortened()
    {
        var outcomes = Enumerable.Range(1, 30).Select(i =>
            new StepOutcome(Step(ActionNames.RevokeSessions, $"user{i}@contoso.com"), ActionResult.Failed(new string('x', 900), "x"))).ToList();
        var lines = System.Text.Json.JsonSerializer.Deserialize<string[]>(For(outcomes)![NotifyTeamsAction.NotesParameter])!;

        Assert.Equal(10, lines.Length);
        Assert.Equal("And 21 more, listed in the audit table and the incident's comment.", lines[^1]);
        Assert.Contains("user1@contoso.com", lines[0], StringComparison.Ordinal);
        Assert.True(lines[0].Length < 300, lines[0]);
    }

    [Fact]
    public void The_same_thing_not_done_is_posted_once_but_another_rule_or_an_approved_retry_is_news()
    {
        string Once(string rule, string correlation, string? approvedBy = null) => For(
            [new(Step(ActionNames.DeleteInboxRule) with { Parameters = new Dictionary<string, string> { ["ruleId"] = rule, ["summary"] = correlation } }, ActionResult.Failed("boom", "x"), approvedBy)],
            correlation: correlation)![NotifyTeamsAction.OnceParameter];

        Assert.Equal(Once("a", "run-1"), Once("a", "run-2"));
        Assert.NotEqual(Once("a", "run-1"), Once("b", "run-1"));
        Assert.NotEqual(Once("a", "run-1", Kit.ApproverUpn), Once("a", "run-2", Kit.ApproverUpn));
    }

    [Fact]
    public void An_undo_that_fails_says_so_and_pages_nobody()
    {
        var card = For([new(Step(ActionNames.IsolateDevice), ActionResult.Failed("boom", "x"))], PlaybookTypes.RespondUndo)!;
        Assert.Equal("false", card[NotifyTeamsAction.PriorityParameter]);
        Assert.Contains("run the undo playbook again", card[NotifyTeamsAction.MessageParameter], StringComparison.Ordinal);
    }
}
