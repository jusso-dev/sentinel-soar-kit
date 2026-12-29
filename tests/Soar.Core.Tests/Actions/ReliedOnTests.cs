using Soar.Core.Actions;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Email;
using Microsoft.Extensions.Logging.Abstractions;
using Soar.Core.Model;
using Soar.Core.Workflow;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

/// <summary>Who last asked for a containment, so that undoing an older one doesn't lift it unnoticed.</summary>
public class ReliedOnTests
{
    private const string Message = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
    private static readonly string Other = Kit.IncidentArmId + "-other";
    private readonly Kit _kit = new();

    private async Task<ActionRecord> Do(string action, string target, string incident, Dictionary<string, string>? parameters = null, string correlation = "one")
    {
        var request = Kit.Request(target, Kit.ApproverUpn, parameters) with { IncidentArmId = incident, CorrelationId = correlation };
        var result = await _kit.Actions.Find(action).ExecuteAsync(request, default);
        // "Already removed" still says somebody wants it gone. A refusal by a guard doesn't get this far.
        Assert.True(result.Status == ActionStatus.Succeeded || result.ErrorCode is GuardCodes.AlreadySet or GuardCodes.NotFound, result.Message);
        return new(incident, action, target, result.ExternalId, correlation, parameters);
    }

    private async Task<string?> Latest(ActionRecord record) =>
        await _kit.Actions.Find(record.ActionName).ReliedOnByAsync(record, [], default) is [.., var newest] ? newest : null;

    private static Dictionary<string, string> To(string recipients) => new() { [SoftDeleteEmailAction.RecipientsParameter] = recipients };

    [Fact]
    public async Task A_later_incident_on_the_same_account_is_named_and_the_same_incident_isnt()
    {
        var first = await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId);
        Assert.Null(await Latest(first));

        await Do(ActionNames.DisableUser, Kit.AliceId, Other, correlation: "two");
        Assert.Equal(Other, await Latest(first));
    }

    [Fact]
    public async Task A_message_is_relied_on_only_for_the_mailboxes_both_removed_it_from()
    {
        var first = await Do(ActionNames.SoftDeleteEmail, Message, Kit.IncidentArmId, To("carol@contoso.com"));

        await Do(ActionNames.SoftDeleteEmail, Message, Other, To("dan@contoso.com"), "two");
        Assert.Null(await Latest(first));

        await Do(ActionNames.SoftDeleteEmail, Message, Other, To("carol@contoso.com,dan@contoso.com"), "three");
        Assert.Equal(Other, await Latest(first));
    }

    /// <summary>One message gives a step for each folder its copies were in, and they're undone one by one.</summary>
    [Fact]
    public async Task Putting_one_mailbox_back_keeps_the_note_about_the_others()
    {
        var carol = await Do(ActionNames.SoftDeleteEmail, Message, Kit.IncidentArmId, To("carol@contoso.com"));
        var dan = await Do(ActionNames.SoftDeleteEmail, Message, Kit.IncidentArmId, To("dan@contoso.com"), "two");
        await Do(ActionNames.SoftDeleteEmail, Message, Other, To("dan@contoso.com"), "three");

        await _kit.Actions.Find(ActionNames.SoftDeleteEmail).RollbackAsync(carol, default, Kit.ApproverUpn);
        Assert.Equal(Other, await Latest(dan));
    }

    /// <summary>A later run for someone else must not hide that the message was asked for again for this one.</summary>
    [Fact]
    public async Task A_run_for_other_mailboxes_doesnt_hide_who_asked_for_this_one()
    {
        var first = await Do(ActionNames.SoftDeleteEmail, Message, Kit.IncidentArmId, To("carol@contoso.com"));
        await Do(ActionNames.SoftDeleteEmail, Message, Other, To("carol@contoso.com"), "two");
        await Do(ActionNames.SoftDeleteEmail, Message, Kit.IncidentArmId + "-third", To("dan@contoso.com"), "three");

        Assert.Equal(Other, await Latest(first));
    }

    /// <summary>The same for an account: a run of this incident after another's doesn't wipe the other's.</summary>
    [Fact]
    public async Task This_incident_acting_again_doesnt_forget_the_other_one()
    {
        var first = await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId);
        await Do(ActionNames.DisableUser, Kit.AliceId, Other, correlation: "two");
        _kit.Time.Advance(TimeSpan.FromHours(25));
        await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId, correlation: "three");

        Assert.Equal(Other, await Latest(first));
    }

    /// <summary>A card that names three of five must say there are more.</summary>
    [Fact]
    public async Task A_card_says_how_many_other_incidents_it_hasnt_named()
    {
        await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId);
        foreach (var n in Enumerable.Range(1, 5))
        {
            await Do(ActionNames.DisableUser, Kit.AliceId, $"{Kit.IncidentArmId}-{n}", correlation: $"c{n}");
        }

        var plan = await new UndoPlanner(_kit.History, _kit.Actions, _kit.Ledger, _kit.SentinelLogs, _kit.Directory, NullLogger<UndoPlanner>.Instance)
            .PlanAsync(Fixtures.Incident("phish-malicious") with { IncidentArmId = Kit.IncidentArmId }, default);

        Assert.Contains("and 2 more", Assert.Single(plan.Steps).Warning, StringComparison.Ordinal);
    }

    /// <summary>A consent given again is a new grant with a new ID. Restoring the old one gives the app its access back.</summary>
    [Fact]
    public async Task A_consent_given_again_and_revoked_again_counts_against_restoring_the_first()
    {
        Dictionary<string, string> Grant() => new()
        {
            [RevokeOAuthGrantAction.PrincipalIdParameter] = Kit.AliceId,
            [RevokeOAuthGrantAction.ClientIdParameter] = "client-1",
        };
        var first = await Do(ActionNames.RevokeOAuthGrant, "grantAliceAbcdef", Kit.IncidentArmId, Grant());

        await Do(ActionNames.RevokeOAuthGrant, "grantAliceGhijkl", Other, Grant(), "two");
        Assert.Equal(Other, await Latest(first));
    }

    [Fact]
    public async Task What_only_would_have_been_done_is_not_relied_on()
    {
        var first = await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId);
        _kit.Config.Mode = SoarMode.DryRun;
        await _kit.Actions.Find(ActionNames.DisableUser).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn) with { IncidentArmId = Other, CorrelationId = "two" }, default);
        Assert.Null(await Latest(first));
    }

    [Fact]
    public async Task Lifting_it_clears_who_relied_on_it()
    {
        var first = await Do(ActionNames.DisableUser, Kit.AliceId, Kit.IncidentArmId);
        await Do(ActionNames.DisableUser, Kit.AliceId, Other, correlation: "two");

        Assert.Equal(ActionStatus.Succeeded, (await _kit.Actions.Find(ActionNames.DisableUser).RollbackAsync(first, default, Kit.ApproverUpn)).Status);
        Assert.Null(await Latest(first));
    }
}
