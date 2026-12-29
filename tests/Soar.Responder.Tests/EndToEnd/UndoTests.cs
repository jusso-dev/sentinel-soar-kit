using System.Net;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>Undo, and approvals that were refused, end to end like <see cref="EndToEndTests"/>.</summary>
public class UndoTests
{
    /// <summary>Somebody presses undo six times, and once more when it's done.</summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, Trouble.None)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, Trouble.All)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, Trouble.None)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, Trouble.All)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, Trouble.None)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, Trouble.All)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, Trouble.None)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, Trouble.All)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, Trouble.None)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, Trouble.All)]
    public async Task Undo_puts_back_everything_once(string fixture, string playbook, Trouble trouble)
    {
        using var world = new World(trouble);
        var done = await world.RunAsync(fixture, playbook);

        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => world.PostAsync(fixture, PlaybookTypes.RespondUndo)));
        await world.FinishedAsync();
        AssertUndone(world, done, "undo");
        Assert.Contains("soar-undone", world.Microsoft.Labels);

        var undone = world.Microsoft.Changes.Count;
        Assert.Empty((await world.UndoAsync(fixture)).Outcomes);
        Assert.Equal(undone, world.Microsoft.Changes.Count);
        Assert.Empty(world.Microsoft.Unexpected);
    }

    /// <summary>Every call of an undo fails once, one undo for each. Pressing it again finishes the rest, and nothing is put back twice.</summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, HttpStatusCode.Unauthorized)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, (HttpStatusCode)0)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, HttpStatusCode.Unauthorized)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, (HttpStatusCode)0)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, HttpStatusCode.Unauthorized)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, (HttpStatusCode)0)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, HttpStatusCode.Unauthorized)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, (HttpStatusCode)0)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, HttpStatusCode.Unauthorized)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, (HttpStatusCode)0)]
    public async Task Any_one_call_of_an_undo_can_fail(string fixture, string playbook, HttpStatusCode status)
    {
        int calls;
        using (var world = new World(Trouble.None))
        {
            await world.RunAsync(fixture, playbook);
            var before = world.Microsoft.Calls;
            await world.UndoAsync(fixture);
            calls = world.Microsoft.Calls - before;
        }

        Assert.InRange(calls, 5, 100);
        await Parallel.ForEachAsync(Enumerable.Range(1, calls), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (call, _) =>
        {
            using var world = new World(Trouble.None);
            var done = await world.RunAsync(fixture, playbook);
            world.Microsoft.Fails = (world.Microsoft.Calls + call, status);
            var first = await world.UndoAsync(fixture);
            var why = $"call {call} ({world.Microsoft.Failed}) failed with {(int)status}: {string.Join("; ", first.Outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status} {o.Result.Message}"))}";
            Assert.True(first.Outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded) == world.Microsoft.Changes.Count - done.Count, "Not reported: " + why);
            await world.UndoAsync(fixture);
            AssertUndone(world, done, why);
        });
    }

    /// <summary>It was put back and the answer got lost, or the app stopped there. That isn't a failure, and it's off the list.</summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "enable", ActionNames.DisableUser, true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "enable", ActionNames.DisableUser, false)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "unisolate", ActionNames.IsolateDevice, true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "unisolate", ActionNames.IsolateDevice, false)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "unblock", ActionNames.BlockIndicator, true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "unblock", ActionNames.BlockIndicator, false)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, "regrant", ActionNames.RevokeOAuthGrant, true)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, "regrant", ActionNames.RevokeOAuthGrant, false)]
    public async Task What_was_undone_just_before_the_answer_got_lost_still_counts(string fixture, string playbook, string change, string action, bool died)
    {
        using var world = new World(Trouble.None);
        var done = await world.RunAsync(fixture, playbook);
        if (died)
        {
            world.Microsoft.DieAfter = change;
        }
        else
        {
            world.Microsoft.LoseAnswerTo = change;
        }

        var undo = await world.UndoAsync(fixture);
        var result = Assert.Single(undo.Outcomes, o => o.Step.ActionName == action).Result;
        Assert.True(result.Status == ActionStatus.Succeeded, result.Message);
        await world.UndoAsync(fixture);
        AssertUndone(world, done, result.Message, mayRepeat: change == "enable" && died); // switching it on again changes nothing
    }

    /// <summary>Graph took the mail away and the answer got lost. The kit can't find out, so it says so, and undo still brings the mail back.</summary>
    [Fact]
    public async Task Mail_that_may_have_been_removed_can_be_put_back()
    {
        using var world = new World(Trouble.None);
        world.Microsoft.LoseAnswerTo = "softDelete";
        var done = await world.RunAsync("phish-malicious", PlaybookTypes.RespondEmail);
        Assert.Contains(world.Microsoft.Comments, c => c.Contains("It may have been done anyway, so undo lists it", StringComparison.Ordinal));
        Assert.Contains(world.Microsoft.Cards, c => c.ToJsonString().Contains("It may have been done anyway", StringComparison.Ordinal));

        var undo = await world.UndoAsync("phish-malicious");
        Assert.Single(undo.Outcomes, o => o.Step.Reason.StartsWith("Its answer got lost", StringComparison.Ordinal));
        AssertUndone(world, done, "undo");
    }

    /// <summary>
    /// The undo card is open, and meanwhile the account is back in another incident. The kit finds it disabled already and
    /// leaves it, which is right, but the approver's card was made before that and says nothing about it.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "enable", "disable alice@contoso.com")]
    public async Task An_undo_card_made_before_another_incident_doesnt_lift_what_that_one_relies_on(string fixture, string playbook, string restore, string done)
    {
        using var world = new World(Trouble.None);
        await world.RunAsync(fixture, playbook);
        var second = AnotherIncident(fixture);
        var asked = 0;
        world.OnApprovalRequested = async request =>
        {
            if (request.Playbook == PlaybookTypes.RespondUndo && Interlocked.Increment(ref asked) == 1)
            {
                await world.PostJsonAsync(second, playbook);
                await world.FinishedOtherThanAsync(PlaybookTypes.RespondUndo);
            }
        };

        var before = world.Microsoft.Changes.Count(c => c.StartsWith(restore, StringComparison.Ordinal));
        var undo = await world.UndoAsync(fixture);

        Assert.Contains(done, world.Microsoft.Changes);
        Assert.True(world.Microsoft.Disabled.ContainsKey(Kit.AliceId), "The account was enabled again, against the second incident.");
        Assert.Equal(before, world.Microsoft.Changes.Count(c => c.StartsWith(restore, StringComparison.Ordinal)));
        var disable = Assert.Single(undo.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.ReliedOn), (disable.Result.Status, disable.Result.ErrorCode));
        Assert.Contains(world.Microsoft.Cards, c => c.ToJsonString().Contains("since the card was made", StringComparison.Ordinal));

        // Running undo again names the other incident, and whoever approves that means it.
        world.OnApprovalRequested = null;
        var again = await world.UndoAsync(fixture);
        var step = Assert.Single(again.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Contains("CAREFUL", step.Step.Reason, StringComparison.Ordinal);
        Assert.Equal(ActionStatus.Succeeded, step.Result.Status);
        Assert.False(world.Microsoft.Disabled.ContainsKey(Kit.AliceId));
    }

    private static string AnotherIncident(string fixture)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json(fixture))!;
        var incident = json["object"]!;
        var name = "b0b0b0b0-0000-4000-8000-000000000001";
        incident["id"] = $"{incident["id"]!.ToString()[..^36]}{name}";
        incident["name"] = name;
        foreach (var alert in incident["properties"]!["alerts"]!.AsArray())
        {
            alert!["properties"]!["systemAlertId"] = $"e1{alert["properties"]!["systemAlertId"]!.ToString()[2..]}";
        }

        return json.ToJsonString();
    }

    [Fact]
    public async Task A_block_somebody_removed_already_is_off_the_list()
    {
        using var world = new World(Trouble.None);
        await world.RunAsync("device-malware", PlaybookTypes.RespondDevice);
        world.Microsoft.Blocks.Clear();

        var result = Assert.Single((await world.UndoAsync("device-malware")).Outcomes, o => o.Step.ActionName == ActionNames.BlockIndicator).Result;
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Contains("already gone", result.Message, StringComparison.Ordinal);
        Assert.Empty((await world.UndoAsync("device-malware")).Outcomes);
    }

    [Fact]
    public async Task An_isolation_still_waiting_for_the_device_is_called_off()
    {
        using var world = new World(Trouble.None);
        world.Microsoft.DeviceOff = true;
        await world.RunAsync("device-malware", PlaybookTypes.RespondDevice);

        var result = Assert.Single((await world.UndoAsync("device-malware")).Outcomes, o => o.Step.ActionName == ActionNames.IsolateDevice).Result;
        Assert.True(result.Status == ActionStatus.Succeeded, result.Message);
        Assert.Equal("Cancelled", world.Microsoft.MachineActions["isolate"]);
        Assert.Empty((await world.UndoAsync("device-malware")).Outcomes);
    }

    /// <summary>Nobody who may decide said yes: only what needs no approval happens, for the playbook and for undo.</summary>
    [Theory]
    [InlineData("no")]
    [InlineData("nobody")]
    [InlineData("outsider")]
    public async Task Without_a_valid_approval_nothing_that_needs_one_happens(string answer)
    {
        using var world = new World(Trouble.None);
        world.Answer = answer switch
        {
            "no" => new(false, Kit.ApproverUpn),
            "outsider" => new(true, "carol@contoso.com"),
            _ => null,
        };
        var done = await world.RunAsync("identity-high", PlaybookTypes.RespondUser);
        Assert.DoesNotContain(done, c => c.StartsWith("disable", StringComparison.Ordinal));
        Assert.Contains(done, c => c.StartsWith("revoke", StringComparison.Ordinal));

        var undo = await world.UndoAsync("identity-high");
        Assert.NotEmpty(undo.Outcomes);
        Assert.All(undo.Outcomes, o => Assert.Equal(ActionStatus.Skipped, o.Result.Status));
        Assert.Equal(done, world.Microsoft.Changes);
        Assert.NotEmpty(await world.Get<IActionHistory>().ListAsync(undo.Input.Incident.IncidentArmId, default));
    }

    private static void AssertUndone(World world, IReadOnlyList<string> done, string why, bool mayRepeat = false)
    {
        // The search for copies didn't list Preston's, so nobody knows where it was. Defender may have removed it.
        var expected = done.Where(World.IsUndoable).Where(c => c != "softDelete preston.morales@contoso.com").Select(c => c.Split(' ') switch
        {
            ["disable", var who] => $"enable {who}",
            ["confirm", var who] => $"dismiss {who}",
            ["isolate", var device] => $"unisolate {device}",
            ["softDelete", "hannah.jarvis@contoso.com"] => "moveToJunk hannah.jarvis@contoso.com", // where it was
            ["softDelete", var who] => $"moveToInbox {who}",
            ["block", var what] => $"unblock {what}",
            ["ungrant", var grant] => $"regrant {grant}",
            _ => throw new InvalidOperationException(c),
        }).Order(StringComparer.Ordinal);
        var undone = world.Microsoft.Changes.Skip(done.Count);
        Assert.Equal(string.Join("; ", expected), string.Join("; ", (mayRepeat ? undone.Distinct() : undone).Order(StringComparer.Ordinal)));
        Assert.True(world.Get<IActionHistory>().ListAsync(world.Incident!, default).Result.All(r => r.Parameters?.GetValueOrDefault("from") == "Unknown"), "Still on the list: " + why);
    }
}
