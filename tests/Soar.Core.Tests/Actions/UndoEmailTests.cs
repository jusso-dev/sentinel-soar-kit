using Microsoft.Extensions.Logging.Abstractions;
using Soar.Core.Actions.Email;
using Soar.Core.Model;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

/// <summary>Undo puts mail back where it was, and leaves it alone when nobody knows.</summary>
public class UndoEmailTests
{
    private const string Id = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
    private readonly Kit _kit = new();

    private static EmailCopy Copy(string to, string? folder) => new(Id, to, "a@b.example", "s", [], folder, EmailAuthResult.Unknown, null, false);

    private Task<ActionResult> RemoveAsync(string recipients, string? from = null)
    {
        var parameters = new Dictionary<string, string> { [SoftDeleteEmailAction.RecipientsParameter] = recipients };
        if (from is not null)
        {
            parameters[SoftDeleteEmailAction.FromParameter] = from;
        }

        return _kit.Actions.Find(ActionNames.SoftDeleteEmail).ExecuteAsync(Kit.Request(Id, Kit.ApproverUpn, parameters), default);
    }

    /// <summary>Everything undo would do, as "action: recipients".</summary>
    private async Task<List<string>> UndoAsync()
    {
        var before = _kit.Email.Calls.Count;
        var plan = await new UndoPlanner(_kit.History, _kit.Actions, _kit.Ledger, _kit.SentinelLogs, _kit.Directory, NullLogger<UndoPlanner>.Instance).PlanAsync(Fixtures.Incident("phish-malicious") with { IncidentArmId = Kit.IncidentArmId }, default);
        foreach (var step in plan.Steps)
        {
            await _kit.Actions.Find(step.ActionName).RollbackAsync(step.Undo!, default, Kit.ApproverUpn);
        }

        return [.. _kit.Email.Calls.Skip(before).Select(c => $"{c.Action}: {string.Join(',', c.Recipients)}").Concat(plan.Notes.Where(n => n.StartsWith("Email", StringComparison.Ordinal)).Select(_ => "note"))];
    }

    [Theory]
    [InlineData("Inbox/folder", null)]
    [InlineData("Junk folder", "Junk")]
    [InlineData("Deleted items", "Deleted items")]
    [InlineData("Quarantine", "Unknown")]
    [InlineData("On-premises/external", "Unknown")]
    [InlineData(null, "Unknown")]
    public void Each_folder_gets_a_step_of_its_own(string? folder, string? from) =>
        Assert.Equal(from, Assert.Single(SoftDeleteEmailAction.ByFolder(Id, ["a@contoso.com"], [Copy("A@contoso.com", folder)])).GetValueOrDefault("from"));

    /// <summary>The search leaves out what Defender has removed. Undoing that would undo Defender.</summary>
    [Fact]
    public async Task Mail_the_search_did_not_list_is_never_put_in_the_inbox()
    {
        var step = Assert.Single(SoftDeleteEmailAction.ByFolder(Id, ["a@contoso.com"], []));
        await RemoveAsync(step["recipients"], step["from"]);
        Assert.Equal(["note"], await UndoAsync());
    }

    [Fact]
    public async Task Mail_removed_twice_goes_back_once_to_where_it_was_first()
    {
        await RemoveAsync("a@contoso.com,b@contoso.com", "Junk");
        await RemoveAsync("a@contoso.com,c@contoso.com");
        await RemoveAsync("b@contoso.com", "Unknown");
        Assert.Equal(["MoveToInbox: c@contoso.com", "MoveToJunk: a@contoso.com,b@contoso.com"], (await UndoAsync()).Order(StringComparer.Ordinal));
        Assert.Empty(await UndoAsync());
    }

    [Fact]
    public async Task A_repeat_that_goes_wrong_does_not_make_the_first_doubtful()
    {
        var action = _kit.Actions.Find(ActionNames.ForcePasswordChange);
        await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        _kit.Time.Advance(TimeSpan.FromDays(2));
        _kit.Identity.ThrowOnCall = new HttpRequestException("The connection was closed.");
        await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.False(Assert.Single(await _kit.History.ListAsync(Kit.IncidentArmId, default)).Unsure);
    }
}
