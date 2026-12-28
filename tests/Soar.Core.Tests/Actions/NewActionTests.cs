using System.Text.Json.Nodes;
using Soar.Core.Abstractions;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Mailbox;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

public class ForcePasswordChangeActionTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Needs_approval_then_sets_the_flag_and_rollback_clears_it()
    {
        var action = _kit.Actions.Find(ActionNames.ForcePasswordChange);
        Assert.Equal(GuardCodes.ApprovalRequired, (await action.ExecuteAsync(Kit.Request(Kit.AliceId), default)).ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default)).Status);
        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.AliceId, null, "c"), default);
        Assert.Equal([$"force-password=True:{Kit.AliceId}", $"force-password=False:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    [Fact]
    public async Task Refuses_protected_identities()
    {
        var result = await _kit.Actions.Find(ActionNames.ForcePasswordChange).ExecuteAsync(Kit.Request(Kit.ServiceAccountId, Kit.ApproverUpn), default);
        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
    }
}

public class DeleteInboxRuleActionTests
{
    private readonly Kit _kit = new();
    private static Dictionary<string, string> Rule(string id) => new() { [DeleteInboxRuleAction.RuleIdParameter] = id };

    public DeleteInboxRuleActionTests() =>
        _kit.MailboxRules.Rules[Kit.AliceId] =
        [
            FakeMailboxRules.Rule("AQAAAJ5dZp8=", "..", forwardTo: ["x@evil.example"]),
            FakeMailboxRules.Rule("AQAAAJ5dZqA=", "other", forwardTo: ["y@evil.example"]),
        ];

    [Fact]
    public async Task Deletes_the_rule_and_keeps_its_definition_in_the_result()
    {
        var result = await _kit.Actions.Find(ActionNames.DeleteInboxRule).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, Rule("AQAAAJ5dZp8=")), default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Contains("x@evil.example", result.Message, StringComparison.Ordinal);
        Assert.Equal((Kit.AliceId, "AQAAAJ5dZp8="), Assert.Single(_kit.MailboxRules.Deleted));
    }

    [Fact]
    public async Task Two_rules_on_one_user_are_separate_actions()
    {
        var action = _kit.Actions.Find(ActionNames.DeleteInboxRule);
        await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, Rule("AQAAAJ5dZp8=")), default);
        var second = await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, Rule("AQAAAJ5dZqA=")), default);
        Assert.Equal(ActionStatus.Succeeded, second.Status);
        Assert.Equal(2, _kit.MailboxRules.Deleted.Count);
    }

    [Fact]
    public async Task Missing_rule_is_skipped()
    {
        var result = await _kit.Actions.Find(ActionNames.DeleteInboxRule).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, Rule("Z29uZQ==")), default);
        Assert.Equal(GuardCodes.NotFound, result.ErrorCode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("a b")]
    [InlineData("../../me")]
    public async Task Invalid_rule_id_is_refused(string? id)
    {
        var parameters = id is null ? null : Rule(id);
        var result = await _kit.Actions.Find(ActionNames.DeleteInboxRule).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn, parameters), default);
        Assert.Equal(GuardCodes.InvalidTarget, result.ErrorCode);
        Assert.Empty(_kit.MailboxRules.Deleted);
    }

    [Fact]
    public async Task Protected_user_is_refused()
    {
        var result = await _kit.Actions.Find(ActionNames.DeleteInboxRule).ExecuteAsync(Kit.Request(Kit.BreakGlassId, Kit.ApproverUpn, Rule("AQAAAJ5dZp8=")), default);
        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
    }
}

public class RevokeOAuthGrantActionTests
{
    private readonly Kit _kit = new();
    private const string GrantId = "AVs6JuUDjkCFV7q2gd8QTPimBBgj5iBFj0C6GwwRxC0";

    private static Dictionary<string, string> Params(string principal) => new()
    {
        [RevokeOAuthGrantAction.PrincipalIdParameter] = principal,
        [RevokeOAuthGrantAction.ClientIdParameter] = "sp-client",
        [RevokeOAuthGrantAction.ResourceIdParameter] = "sp-graph",
        [RevokeOAuthGrantAction.ScopeParameter] = "Mail.ReadWrite offline_access",
    };

    public RevokeOAuthGrantActionTests() =>
        _kit.OAuthGrants.Grants.Add(new(GrantId, "sp-client", "Principal", Kit.AliceId, "sp-graph", "Mail.ReadWrite offline_access"));

    [Fact]
    public async Task A_consent_somebody_removed_already_isnt_claimed()
    {
        _kit.OAuthGrants.Grants.Clear();
        var result = await _kit.Actions.Find(ActionNames.RevokeOAuthGrant).ExecuteAsync(Kit.Request(GrantId, Kit.ApproverUpn, Params(Kit.AliceId)), default);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.NotFound), (result.Status, result.ErrorCode));
        Assert.Empty(await _kit.History.ListAsync(Kit.IncidentArmId, default));
    }

    [Fact]
    public async Task Deletes_per_user_grant_on_approval_and_rollback_recreates_it()
    {
        var action = _kit.Actions.Find(ActionNames.RevokeOAuthGrant);
        var result = await action.ExecuteAsync(Kit.Request(GrantId, Kit.ApproverUpn, Params(Kit.AliceId)), default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal([GrantId], _kit.OAuthGrants.Deleted);

        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, GrantId, GrantId, "c", Params(Kit.AliceId)), default);
        var created = Assert.Single(_kit.OAuthGrants.Created);
        Assert.Equal(("Principal", Kit.AliceId, "Mail.ReadWrite offline_access"), (created.ConsentType, created.PrincipalId, created.Scope));
    }

    [Fact]
    public async Task Tenant_wide_grant_is_refused()
    {
        var result = await _kit.Actions.Find(ActionNames.RevokeOAuthGrant).ExecuteAsync(Kit.Request(GrantId, Kit.ApproverUpn, new Dictionary<string, string>()), default);
        Assert.Equal(GuardCodes.InvalidTarget, result.ErrorCode);
    }

    [Fact]
    public async Task Protected_users_grant_is_refused()
    {
        var result = await _kit.Actions.Find(ActionNames.RevokeOAuthGrant).ExecuteAsync(Kit.Request(GrantId, Kit.ApproverUpn, Params(Kit.GlobalAdminId)), default);
        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
        Assert.Empty(_kit.OAuthGrants.Deleted);
    }

    [Fact]
    public async Task Rollback_skips_incomplete_or_non_guid_grant_parameters()
    {
        var action = _kit.Actions.Find(ActionNames.RevokeOAuthGrant);
        var bad = Params("not-a-guid");
        var result = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, GrantId, GrantId, "c", bad), default);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.NotFound), (result.Status, result.ErrorCode));
        Assert.Empty(_kit.OAuthGrants.Created);
    }
}

public class IncidentActionTests
{
    private readonly Kit _kit = new();

    private static Dictionary<string, string> Close(string classification = "BenignPositive") =>
        new() { [CloseIncidentAction.ClassificationParameter] = classification, [CloseIncidentAction.CommentParameter] = "Known scanner" };

    [Fact]
    public async Task Close_runs_automatically_in_enforce()
    {
        var result = await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: Close()) with { Incident = Fixtures.Incident("merged") }, default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal((Kit.IncidentArmId, IncidentClassification.BenignPositive, "SOAR: Known scanner"), Assert.Single(_kit.Incidents.Closed));
    }

    /// <summary>Defender can add an alert while the close waits hours for an approval.</summary>
    [Fact]
    public async Task An_incident_that_changed_since_it_was_assessed_isnt_closed()
    {
        var close = Kit.Request(Kit.IncidentArmId, parameters: Close());
        _kit.Incidents.Live = new(4, IncidentSeverity.High);
        foreach (var request in new[] { close with { Incident = Fixtures.Incident("merged") }, close })
        {
            var result = await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(request, default);
            Assert.Equal((ActionStatus.Skipped, GuardCodes.IncidentChanged), (result.Status, result.ErrorCode));
        }

        Assert.Empty(_kit.Incidents.Closed);
    }

    [Fact]
    public async Task Close_is_dry_run_in_dry_run()
    {
        _kit.Config.Mode = SoarMode.DryRun;
        Assert.Equal(ActionStatus.DryRun, (await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: Close()), default)).Status);
        Assert.Empty(_kit.Incidents.Closed);
    }

    [Fact]
    public async Task Close_needs_approval_in_approval_only()
    {
        _kit.Config.Mode = SoarMode.ApprovalOnly;
        Assert.Equal(GuardCodes.ApprovalRequired, (await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: Close()), default)).ErrorCode);
    }

    [Theory]
    [InlineData("TruePositive")]
    [InlineData("benignpositive")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("")]
    public async Task Close_refuses_other_classifications(string classification) =>
        Assert.Equal(GuardCodes.InvalidTarget, (await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: Close(classification)), default)).ErrorCode);

    [Fact]
    public async Task Close_refuses_another_incident()
    {
        var other = Kit.IncidentArmId[..^1] + "9";
        Assert.Equal(GuardCodes.InvalidTarget, (await _kit.Actions.Find(ActionNames.CloseIncident).ExecuteAsync(Kit.Request(other, parameters: Close()), default)).ErrorCode);
    }

    private static ActionRequest NotifyRequest(string kind = "Severity", string priority = "false") =>
        Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string>
        {
            [NotifyTeamsAction.KindParameter] = kind, [NotifyTeamsAction.PriorityParameter] = priority,
            [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(["note one"]),
        }) with { Incident = Fixtures.Incident("identity-high") };

    [Theory]
    [InlineData(SoarMode.DryRun)]
    [InlineData(SoarMode.ApprovalOnly)]
    [InlineData(SoarMode.Enforce)]
    public async Task Notify_posts_in_every_mode_but_off(SoarMode mode)
    {
        _kit.Config.Mode = mode;
        var result = await _kit.Actions.Find(ActionNames.NotifyTeams).ExecuteAsync(NotifyRequest("BreakGlass", "true"), default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        var (card, priority, email) = Assert.Single(_kit.Notifications.Posted);
        Assert.True(priority);
        Assert.Null(email);
        Assert.Contains("break-glass", (string?)card["body"]![0]!["text"], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Notify_does_nothing_when_off()
    {
        _kit.Config.Mode = SoarMode.Off;
        Assert.Equal(ActionStatus.Disabled, (await _kit.Actions.Find(ActionNames.NotifyTeams).ExecuteAsync(NotifyRequest(), default)).Status);
        Assert.Empty(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task Notify_is_sent_once_per_incident_and_kind()
    {
        var action = _kit.Actions.Find(ActionNames.NotifyTeams);
        await action.ExecuteAsync(NotifyRequest(), default);
        Assert.Equal(ActionStatus.Duplicate, (await action.ExecuteAsync(NotifyRequest() with { CorrelationId = "later" }, default)).Status);
        Assert.Single(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task Notify_without_the_incident_is_refused() =>
        Assert.Equal(GuardCodes.InvalidTarget, (await _kit.Actions.Find(ActionNames.NotifyTeams).ExecuteAsync(NotifyRequest() with { Incident = null }, default)).ErrorCode);

    [Theory]
    [InlineData("0")]
    [InlineData("999")]
    [InlineData("severity")]
    public async Task Notify_refuses_numeric_or_unknown_kinds(string kind) =>
        Assert.Equal(GuardCodes.InvalidTarget, (await _kit.Actions.Find(ActionNames.NotifyTeams).ExecuteAsync(NotifyRequest(kind), default)).ErrorCode);

    [Fact]
    public async Task Notify_ignores_non_string_entries_in_notes_json()
    {
        var request = Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string>
        {
            [NotifyTeamsAction.KindParameter] = "Severity",
            [NotifyTeamsAction.NotesParameter] = """["valid", 42, {"nested":true}]""",
        }) with { Incident = Fixtures.Incident("identity-high") };

        var result = await _kit.Actions.Find(ActionNames.NotifyTeams).ExecuteAsync(request, default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Single(_kit.Notifications.Posted);
    }

    [Fact]
    public async Task Tag_incident_idempotency_normalizes_order_and_case()
    {
        var action = _kit.Actions.Find(ActionNames.TagIncident);
        var first = await action.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [TagIncidentAction.TagsParameter] = "triage, urgent" }), default);
        var second = await action.ExecuteAsync(Kit.Request(Kit.IncidentArmId, parameters: new Dictionary<string, string> { [TagIncidentAction.TagsParameter] = "URGENT,triage" }) with { CorrelationId = "later" }, default);

        Assert.Equal(ActionStatus.Succeeded, first.Status);
        Assert.Equal(ActionStatus.Duplicate, second.Status);
    }
}
