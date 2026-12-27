using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>End to end over fakes for the new playbooks, with the real enrichment sources.</summary>
public class NewWorkflowTests
{
    private readonly Kit _kit = new();

    private sealed class Ops(Kit kit, ApprovalDecision? decision) : IWorkflowOperations
    {
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request) => kit.Workflow.RequestApprovalAsync(request, default);
        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => Task.FromResult(decision);
        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);
        public Task AuditNotRunAsync(WriteBackInput input) => kit.Workflow.AuditNotRunAsync(input, default);
        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => kit.Workflow.ConfirmAsync(input, default);
        public Task WriteConfirmationAsync(WriteBackInput input) => kit.Workflow.WriteConfirmationAsync(input, default);
        public Task DelayAsync(TimeSpan delay)
        {
            kit.Time.Advance(delay);
            return Task.CompletedTask;
        }

        public DateTimeOffset UtcNow => kit.Time.GetUtcNow();
    }

    private static readonly ApprovalDecision Approved = new(true, Kit.ApproverUpn, "ok");

    private Task<IReadOnlyList<StepOutcome>> Run(string fixture, string playbook, ApprovalDecision? decision = null) =>
        IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident(fixture), playbook, "corr"), "inst", new Ops(_kit, decision));

    [Fact]
    public async Task Inbox_rule_playbook_finds_and_deletes_the_suspicious_rule_after_approval()
    {
        _kit.MailboxRules.Rules[Kit.AliceId] =
        [
            FakeMailboxRules.Rule("AQAAAJ5dZp8=", "..", forwardTo: ["collector@evil.example"]),
            FakeMailboxRules.Rule("AQAAAJ5dZqA=", "Team", forwardTo: ["bob@contoso.com"]),
        ];

        var outcomes = await Run("inbox-rule", PlaybookTypes.RespondInboxRule, Approved);

        Assert.Equal(ActionStatus.Succeeded, Assert.Single(outcomes).Result.Status);
        Assert.Equal((Kit.AliceId, "AQAAAJ5dZp8="), Assert.Single(_kit.MailboxRules.Deleted));
        var (request, card) = Assert.Single(_kit.ApprovalRequester.Requests);
        Assert.Equal(PlaybookTypes.RespondInboxRule, request.Playbook);
        Assert.Contains("collector@evil", card.ToJsonString(), StringComparison.Ordinal);
        Assert.Contains("Set-Mailbox", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Oauth_playbook_revokes_grant_and_sessions_after_approval() =>
        await OauthFlow("oauth-consent");

    /// <summary>Same flow when the incident comes from the 7.9 analytics rule (app ID in custom details).</summary>
    [Fact]
    public async Task Oauth_playbook_works_from_the_analytics_rule_shape() =>
        await OauthFlow("oauth-consent-analytics");

    private async Task OauthFlow(string fixture)
    {
        _kit.OAuthGrants.ServicePrincipals["7a7a7a7a-1111-2222-3333-444444444444"] = new("sp-client", "7a7a7a7a-1111-2222-3333-444444444444", "Mail Helper Pro", null, false);
        _kit.Directory.AddUser("dddddddd-1111-2222-3333-444444444444", "dave@contoso.com");
        _kit.OAuthGrants.Grants.Add(new("grantAliceAbcdef", "sp-client", "Principal", Kit.AliceId, "sp-graph", "User.Read Mail.ReadWrite offline_access"));
        _kit.OAuthGrants.Grants.Add(new("grantOtherAbcdef", "sp-client", "Principal", "eeeeeeee-1111-2222-3333-444444444444", "sp-graph", "Mail.Read"));
        _kit.OAuthGrants.Grants.Add(new("grantTenantAbcde", "sp-client", "AllPrincipals", null, "sp-graph", "Files.Read.All"));

        var outcomes = await Run(fixture, PlaybookTypes.RespondOAuthConsent, Approved);

        Assert.Equal(["grantAliceAbcdef"], _kit.OAuthGrants.Deleted);
        Assert.Contains($"revoke:{Kit.AliceId}", _kit.Identity.Calls);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));
        var comment = Assert.Single(_kit.Incidents.Comments).Message;
        Assert.Contains("tenant-wide admin consent", comment, StringComparison.Ordinal);
        Assert.Contains("no verified publisher", comment, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Notify_playbook_writes_the_enrichment_comment_and_posts_the_card()
    {
        _kit.Profiles.Risk[Kit.AliceId] = "high";

        var outcomes = await Run("identity-high", PlaybookTypes.Notify);

        Assert.Equal(ActionNames.NotifyTeams, Assert.Single(outcomes).Step.ActionName);
        var comment = Assert.Single(_kit.Incidents.Comments).Message;
        Assert.Contains("User alice@contoso.com: enabled, risk high", comment, StringComparison.Ordinal);
        Assert.Contains("Enrichment (", comment, StringComparison.Ordinal);
        Assert.Single(_kit.Notifications.Posted);
    }

    /// <summary>Notify runs again when an incident turns High. Only one that had no card gets one, and a comment.</summary>
    [Theory]
    [InlineData(SoarMode.Enforce)]
    [InlineData(SoarMode.DryRun)]
    public async Task The_run_for_an_incident_that_turned_high_says_nothing_if_there_was_a_card(SoarMode mode)
    {
        _kit.Config.Mode = mode;
        var high = Fixtures.Incident("identity-high");
        Task Notify(IncidentContext incident, bool followUp) => IncidentWorkflow.RunAsync(
            new WorkflowInput(incident, PlaybookTypes.Notify, "c") { FollowUp = followUp }, "inst", new Ops(_kit, null));

        await Notify(high with { Severity = IncidentSeverity.Low }, false);
        Assert.Empty(_kit.Notifications.Posted);
        var comments = _kit.Incidents.Comments.Count;

        await Notify(high, true);
        Assert.Single(_kit.Notifications.Posted);
        Assert.Equal(comments + 1, _kit.Incidents.Comments.Count);

        await Notify(high, true);
        Assert.Single(_kit.Notifications.Posted);
        Assert.Equal(comments + 1, _kit.Incidents.Comments.Count);
    }

    [Fact]
    public async Task Notify_in_dry_run_still_posts_the_card()
    {
        _kit.Config.Mode = SoarMode.DryRun;
        await Run("identity-high", PlaybookTypes.Notify);
        Assert.Single(_kit.Notifications.Posted);
        Assert.Contains("soar-dryrun", Assert.Single(_kit.Incidents.Labels).Labels);
    }

    [Fact]
    public async Task Known_benign_incident_is_closed_with_no_card()
    {
        _kit.Config.NoiseReduction.KnownBenign.Add(new KnownBenignRule
        {
            Name = "Nessus", AlertNamePattern = "Nessus scan from *", Owner = "secops",
            AddedOn = _kit.Time.GetUtcNow().AddDays(-30), ReviewBy = _kit.Time.GetUtcNow().AddDays(30),
        });

        await Run("known-benign", PlaybookTypes.Notify);

        Assert.Equal(IncidentClassification.BenignPositive, Assert.Single(_kit.Incidents.Closed).Classification);
        Assert.Empty(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task Duplicate_labels_are_written_even_with_no_steps()
    {
        _kit.SentinelLogs.Respond = _ =>
        [
            new JsonObject
            {
                ["IncidentName"] = "orig", ["IncidentNumber"] = 50, ["Title"] = "Impossible travel activity", ["Severity"] = "High", ["SameAlerts"] = true,
                ["SharedEntities"] = new JsonArray(Kit.AliceUpn), ["CreatedTime"] = _kit.Time.GetUtcNow().AddHours(-2).ToString("o", System.Globalization.CultureInfo.InvariantCulture),
            },
        ];

        var outcomes = await Run("identity-high", PlaybookTypes.Notify);

        Assert.Empty(outcomes);
        Assert.Contains(IncidentLabels.Duplicate, Assert.Single(_kit.Incidents.Labels).Labels);
        Assert.Empty(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task Approval_requests_carry_the_card_and_playbook()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        var (request, card) = Assert.Single(_kit.ApprovalRequester.Requests);
        Assert.Equal(PlaybookTypes.RespondUser, request.Playbook);
        Assert.Equal("AdaptiveCard", (string?)card["type"]);
    }

    [Fact]
    public async Task Label_failure_does_not_fail_the_run()
    {
        _kit.Incidents.ThrowOnLabels = new HttpRequestException("ARM 500");
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        Assert.Single(_kit.Incidents.Comments);
    }
}

public class WeeklyReportTests
{
    private readonly Kit _kit = new();

    private JsonObject[] _health = [Health("Data connector", "Office 365", 0, failing: false), Health("Automation rule", "SOAR respond-user", 0, failing: false)];

    private static JsonObject Health(string type, string name, int failures, bool failing) =>
        new() { ["Type"] = type, ["Name"] = name, ["Failures"] = failures, ["Failing"] = failing ? 1 : 0 };

    private JsonObject[] _blocks = [];

    private void Script() => _kit.SentinelLogs.Respond = q => q.Contains("SentinelHealth", StringComparison.Ordinal) ? _health
        : q.Contains("block-indicator:rollback", StringComparison.Ordinal) ? _blocks
        : q.Contains("SoarAudit_CL\n| where TimeGenerated", StringComparison.Ordinal) && !q.Contains("SecurityIncident", StringComparison.Ordinal)
        ? [new JsonObject { ["Actions"] = 9, ["Approved"] = 3, ["TimedOut"] = 1, ["Denied"] = 2, ["Failures"] = 1, ["SkippedProtected"] = 1, ["DryRun"] = 4, ["DryRunActions"] = "[\"isolate-device\",\"close-incident\"]", ["CardsFailed"] = 2 }]
        : [new JsonObject { ["Incidents"] = 12, ["High"] = 2, ["Medium"] = 5, ["Low"] = 4, ["Informational"] = 1, ["MeanMinutesToContain"] = 17.5 }];

    [Fact]
    public async Task Builds_and_posts_the_report()
    {
        Script();
        var report = await _kit.Reports.RunAsync(default);

        Assert.NotNull(report);
        Assert.Equal((12, 2, 9, 3, 1, 1, 4), (report!.Incidents, report.High, report.ActionsTaken, report.Approved, report.TimedOut, report.SkippedProtected, report.DryRunActions));
        Assert.Equal(17.5, report.MeanMinutesToContain);
        Assert.Equal(["close-incident", "isolate-device"], report.ActionsStillInDryRun);
        var (_, priority, email) = Assert.Single(_kit.Notifications.Posted);
        Assert.False(priority);
        Assert.Null(email);
        Assert.Equal(TimeSpan.FromDays(7), _kit.SentinelLogs.Queries[0].Timespan);
        Assert.Equal((2, 2), (report.HealthReporting, report.CardsFailed));
        Assert.Empty(report.Failing);
        Assert.Empty(report.Notes);
    }

    [Fact]
    public async Task Names_the_connectors_and_rules_that_are_failing()
    {
        _health = [Health("Data connector", "Office 365", 37, failing: true), Health("Automation rule", "SOAR respond-user", 4, failing: false)];
        Script();
        var report = await _kit.Reports.RunAsync(default);

        // The rule failed earlier in the week but its last run worked, so it isn't listed.
        Assert.Equal(["Data connector \"Office 365\" (37 failed reports this week)"], report!.Failing);
        var card = Assert.Single(_kit.Notifications.Posted).Card.ToJsonString();
        Assert.Contains("1 of 2 failing or silent", card, StringComparison.Ordinal);
        Assert.Contains("Failing or silent", card, StringComparison.Ordinal);
        Assert.Contains("1 of 2 failing or silent", SoarCards.ReportHtml(report), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_connector_that_went_quiet_is_not_left_out()
    {
        var quiet = Health("Data connector", "Office 365", 12, failing: false);
        quiet["Silent"] = 1;
        quiet["LastReport"] = "2026-11-14T03:00:00Z";
        _health = [quiet];
        Script();
        Assert.Equal(["Data connector \"Office 365\" (no health report since 2026-11-14 03:00 UTC: removed, switched off or broken)"], (await _kit.Reports.RunAsync(default))!.Failing);
    }

    [Fact]
    public async Task Lists_the_blocks_that_end_this_week_and_looks_back_far_enough_to_find_them()
    {
        _kit.Config.Indicators.ExpiryDays = 45;
        _blocks = [new() { ["Target"] = "203.0.113.50" }, new() { ["Target"] = "<b>bad.example" }];
        Script();
        var report = await _kit.Reports.RunAsync(default);

        Assert.Equal(["203.0.113.50", "<b>bad.example"], report!.BlocksEnding);
        Assert.Contains("Defender blocks that end this week (2)", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("<b>bad", SoarCards.ReportHtml(report), StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromDays(46), _kit.SentinelLogs.Queries.Single(q => q.Query.Contains("block-indicator:rollback", StringComparison.Ordinal)).Timespan);
    }

    [Fact]
    public async Task Lists_known_benign_rules_that_stopped_or_are_about_to()
    {
        Script();
        var now = _kit.Time.GetUtcNow();
        KnownBenignRule Rule(string name, TimeSpan? due) => new() { Name = name, Owner = "ops@contoso.com", AlertNamePattern = "x", ReviewBy = due is { } d ? now + d : null };
        _kit.Config.NoiseReduction.KnownBenign = [Rule("fine", TimeSpan.FromDays(60)), Rule("soon", TimeSpan.FromDays(10)), Rule("late", TimeSpan.FromDays(-3)), Rule("never", null)];

        var report = await _kit.Reports.RunAsync(default);

        Assert.Collection(report!.RulesToReview,
            r => Assert.Equal("\"never\" (owner ops@contoso.com): no review date, so it closes nothing", r),
            r => Assert.StartsWith("\"late\" (owner ops@contoso.com): stopped closing incidents on ", r, StringComparison.Ordinal),
            r => Assert.StartsWith("\"soon\" (owner ops@contoso.com): stops closing incidents on ", r, StringComparison.Ordinal));
        Assert.Contains("Known-benign rules to review", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_health_data_is_not_reported_as_healthy()
    {
        _health = [];
        Script();
        var report = await _kit.Reports.RunAsync(default);

        Assert.Contains(report!.Notes, n => n.Contains("no health data", StringComparison.Ordinal));
        var card = Assert.Single(_kit.Notifications.Posted).Card.ToJsonString();
        Assert.DoesNotContain("none failing", card, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Emails_valid_addresses_when_configured()
    {
        Script();
        _kit.Config.Report.EmailTo = ["soc@contoso.com", "not an address", "SOC@contoso.com"];
        await _kit.Reports.RunAsync(default);
        var email = Assert.Single(_kit.Notifications.Posted).Email!;
        Assert.Equal(["soc@contoso.com"], email.To);
        Assert.Contains("<h2>SOAR weekly report</h2>", email.Html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failing_query_still_posts_with_a_note()
    {
        _kit.SentinelLogs.Throw = new InvalidOperationException("LA down");
        var report = await _kit.Reports.RunAsync(default);
        Assert.Equal(4, report!.Notes.Count);
        Assert.Null(report.HealthReporting);
        Assert.Contains("couldn", Assert.Single(_kit.Notifications.Posted).Card.ToJsonString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(SoarMode.Off, true)]
    [InlineData(SoarMode.Enforce, false)]
    public async Task Skipped_when_off_or_switched_off(SoarMode mode, bool quickWinOn)
    {
        _kit.Config.Mode = mode;
        _kit.Config.QuickWins[QuickWins.WeeklyReport] = quickWinOn;
        Assert.Null(await _kit.Reports.RunAsync(default));
        Assert.Empty(_kit.Notifications.Posted);
    }
}
