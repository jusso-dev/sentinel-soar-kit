using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Decisions;

/// <summary>
/// Fixture-driven decision tests (DESIGN.md 11.4): a rule change shows exactly which incidents change outcome.
/// </summary>
public class DecisionEngineTests
{
    private readonly Kit _kit = new();

    private ResponsePlan Plan(string fixture, string playbook) => _kit.Decisions.Plan(Fixtures.Incident(fixture), playbook);

    private static string[] Summary(ResponsePlan plan) =>
        [.. plan.Steps.Select(s => $"{s.ActionName}:{s.TargetId}:{s.Mode}")];

    [Fact]
    public void High_identity_incident_revokes_and_confirms_automatically_and_asks_to_disable()
    {
        var plan = Plan("identity-high", PlaybookTypes.RespondUser);
        Assert.Equal(
        [
            $"revoke-sessions:{Kit.AliceId}:Auto",
            $"confirm-compromised:{Kit.AliceId}:Auto",
            $"disable-user:{Kit.AliceId}:RequiresApproval",
        ], Summary(plan));
    }

    [Fact]
    public void Medium_identity_incident_needs_approval_to_confirm_and_never_disables()
    {
        var plan = Plan("identity-medium", PlaybookTypes.RespondUser);
        Assert.Equal(
        [
            $"revoke-sessions:{Kit.BobUpn}:Auto",
            $"confirm-compromised:{Kit.BobUpn}:RequiresApproval",
        ], Summary(plan));
    }

    [Fact]
    public void Medium_device_incident_scans_and_collects_and_asks_to_isolate()
    {
        var plan = Plan("device-malware", PlaybookTypes.RespondDevice);
        Assert.Equal(
        [
            $"run-av-scan:{Kit.Workstation}:Auto",
            $"collect-package:{Kit.Workstation}:Auto",
            $"isolate-device:{Kit.Workstation}:RequiresApproval",
        ], Summary(plan));
    }

    [Fact]
    public void Low_device_incident_does_nothing()
    {
        var plan = Plan("device-low", PlaybookTypes.RespondDevice);
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.Contains("below Medium", StringComparison.Ordinal));
    }

    [Fact]
    public void Malicious_phish_is_soft_deleted_automatically_for_all_recipients()
    {
        var plan = Plan("phish-malicious", PlaybookTypes.RespondEmail);
        var step = Assert.Single(plan.Steps);
        Assert.Equal(ActionNames.SoftDeleteEmail, step.ActionName);
        Assert.Equal(ActionMode.Auto, step.Mode);
        Assert.Equal("hannah.jarvis@contoso.com,preston.morales@contoso.com", step.Parameters!["recipients"]);
        Assert.Contains(plan.Notes, n => n.Contains("New-TenantAllowBlockListItems", StringComparison.Ordinal)
            && n.Contains("billing@evil-invoices.example", StringComparison.Ordinal));
    }

    [Fact]
    public void User_reported_message_without_malicious_verdict_needs_approval()
    {
        var step = Assert.Single(Plan("phish-user-reported", PlaybookTypes.RespondEmail).Steps);
        Assert.Equal(ActionMode.RequiresApproval, step.Mode);
    }

    [Fact]
    public void Indicators_are_blocked_only_with_a_threat_intel_match()
    {
        var incident = Fixtures.Incident("ioc-mixed");
        incident = incident with
        {
            Indicators = [.. incident.Indicators.Select(i => i with { ThreatIntelMatch = i.Value is "198.51.100.23" or "66ff8abe7238aa19d0c718e03096f23efc6dce95" })],
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondIoc);

        Assert.Equal(
        [
            "block-indicator:198.51.100.23:RequiresApproval",
            "block-indicator:66ff8abe7238aa19d0c718e03096f23efc6dce95:Auto",
        ], Summary(plan));
        Assert.Equal(2, plan.Notes.Count(n => n.Contains("no threat intel match", StringComparison.Ordinal)));
    }

    [Fact]
    public void Notify_playbook_never_plans_response_actions()
    {
        foreach (var name in Fixtures.Names)
        {
            Assert.All(_kit.Decisions.Plan(Fixtures.Incident(name), PlaybookTypes.Notify).Steps,
                s => Assert.Contains(s.ActionName, new[] { ActionNames.NotifyTeams, ActionNames.CloseIncident }));
        }
    }

    [Fact]
    public void Too_many_users_forces_every_user_action_to_approval()
    {
        _kit.Config.FanOut.MaxUsers = 1;
        var incident = Fixtures.Incident("identity-high") with
        {
            Accounts = [new AccountEntity(Kit.AliceUpn, Kit.AliceId), new AccountEntity(Kit.BobUpn, Kit.BobId)],
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondUser);

        Assert.All(plan.Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Contains(plan.Notes, n => n.Contains("over the cap", StringComparison.Ordinal));
    }

    [Fact]
    public void Default_fan_out_caps_match_the_design()
    {
        var caps = new Options.FanOutOptions();
        Assert.Equal((5, 10, 20), (caps.MaxUsers, caps.MaxDevices, caps.MaxIndicators));
    }

    [Fact]
    public void Unknown_playbook_throws() =>
        Assert.Throws<ArgumentException>(() => Plan("identity-high", "format-c"));

    [Fact]
    public void Wrong_playbook_for_the_entities_plans_nothing()
    {
        Assert.Empty(Plan("device-malware", PlaybookTypes.RespondUser).Steps);
        Assert.Empty(Plan("identity-high", PlaybookTypes.RespondEmail).Steps);
    }

    /// <summary>
    /// Snapshot across every fixture and playbook, without enrichment. a = Auto, r = approval, n = notify.
    /// Update deliberately when a rule changes. Notify uses a Monday 09:00 UTC clock with UTC business hours.
    /// </summary>
    [Fact]
    public void Plan_snapshot_across_all_fixtures()
    {
        string Summary(string fixture, string playbook)
        {
            var incident = Fixtures.Incident(fixture) with
            {
                Enrichment = new IncidentEnrichment { EnrichedAt = new DateTimeOffset(2026, 11, 16, 9, 0, 0, TimeSpan.Zero) },
            };
            var steps = _kit.Decisions.Plan(incident, playbook).Steps;
            return $"{playbook}={steps.Count(s => s.Mode == ActionMode.Auto)}a/{steps.Count(s => s.Mode == ActionMode.RequiresApproval)}r"
                + (steps.Any(s => s.Mode == ActionMode.Notify) ? "/1n" : "");
        }

        var snapshot = Fixtures.Names.ToDictionary(n => n, n => string.Join(" | ", PlaybookTypes.All.Order(StringComparer.Ordinal).Select(p => Summary(n, p))));

        var expected = new Dictionary<string, string>
        {
            ["breakglass"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/1r",
            ["breakglass-signin"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/1r",
            ["device-low"] = "notify=0a/0r | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["device-malware"] = "notify=0a/0r/1n | respond-device=2a/1r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["identity-high"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/1r",
            ["identity-medium"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=1a/1r",
            ["inbox-rule"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=1a/1r",
            ["ioc-mixed"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["known-benign"] = "notify=0a/0r | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["malformed-entities"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/1r",
            ["oauth-consent"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/2r",
            ["oauth-consent-analytics"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/2r",
            ["merged"] = "notify=0a/0r/1n | respond-device=2a/1r | respond-email=1a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=4a/2r",
            ["phish-malicious"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=1a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["phish-user-reported"] = "notify=0a/0r | respond-device=0a/0r | respond-email=0a/1r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=0a/0r",
            ["privileged-role"] = "notify=0a/0r/1n | respond-device=0a/0r | respond-email=0a/0r | respond-inbox-rule=0a/0r | respond-ioc=0a/0r | respond-oauth-consent=0a/0r | respond-user=2a/1r",
        };

        // In full, because xunit cuts long values short and these are meant to be read and pasted in above.
        var changed = snapshot.Where(row => expected.GetValueOrDefault(row.Key) != row.Value).Select(row => $"            [\"{row.Key}\"] = \"{row.Value}\",");
        Assert.True(snapshot.Count == expected.Count && !changed.Any(), $"The plans changed. If that's what you meant, these are the new rows:\n{string.Join('\n', changed)}");
    }
}

public class ModePolicyTests
{
    [Theory]
    [InlineData(SoarMode.Off, ActionMode.Auto, StepExecution.Skip)]
    [InlineData(SoarMode.Off, ActionMode.RequiresApproval, StepExecution.Skip)]
    [InlineData(SoarMode.DryRun, ActionMode.Auto, StepExecution.DryRun)]
    [InlineData(SoarMode.DryRun, ActionMode.RequiresApproval, StepExecution.DryRun)]
    [InlineData(SoarMode.ApprovalOnly, ActionMode.Auto, StepExecution.AwaitApproval)]
    [InlineData(SoarMode.ApprovalOnly, ActionMode.RequiresApproval, StepExecution.AwaitApproval)]
    [InlineData(SoarMode.Enforce, ActionMode.Auto, StepExecution.Execute)]
    [InlineData(SoarMode.Enforce, ActionMode.RequiresApproval, StepExecution.AwaitApproval)]
    [InlineData(SoarMode.Off, ActionMode.Notify, StepExecution.Skip)]
    [InlineData(SoarMode.DryRun, ActionMode.Notify, StepExecution.Execute)]
    [InlineData(SoarMode.ApprovalOnly, ActionMode.Notify, StepExecution.Execute)]
    [InlineData(SoarMode.Enforce, ActionMode.Notify, StepExecution.Execute)]
    public void Resolve(SoarMode mode, ActionMode planned, StepExecution expected) =>
        Assert.Equal(expected, ModePolicy.Resolve(mode, planned));

    [Fact]
    public void Default_mode_is_dry_run() => Assert.Equal(SoarMode.DryRun, new Options.SoarOptions().Mode);
}
