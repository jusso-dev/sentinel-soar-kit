using Soar.Core.Abstractions;
using Soar.Core.Actions.Incidents;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>An approval can come hours after the card, when the incident isn't what it was (DESIGN.md 5.5).</summary>
public class LateApprovalTests
{
    private static readonly PlannedStep Disable = new(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "Because");
    private static readonly IncidentState FalsePositive = new("Closed", "FalsePositive", "Travelling, checked by phone", []);
    private readonly Kit _kit = new();

    private Task<ActionResult> Run(PlannedStep? step = null, string? approvedBy = Kit.ApproverUpn, string? statusThen = "New") =>
        _kit.Workflow.RunStepAsync(new(new(Fixtures.Incident("identity-high") with { Status = statusThen }, PlaybookTypes.RespondUser, "corr") { InstanceId = "inst" }, step ?? Disable, approvedBy), default);

    public static TheoryData<string, string?, string?, string, bool> Closings => new()
    {
        { "Closed", "FalsePositive", "Travelling", "x", false },
        { "closed", "benignpositive", null, "x", false },
        { "Closed", "TruePositive", null, "x", true },
        { "Closed", "Undetermined", null, "x", true },
        { "Closed", null, null, "x", true },
        { "Active", "FalsePositive", "Reopened since", "x", true },
        { "Closed", "FalsePositive", null, IncidentLabels.MergedAway, true }, // the threat goes on in the other one
        { "Closed", "BenignPositive", "SOAR: known scanner", "x", true }, // closed by a playbook, so nobody looked
    };

    [Theory]
    [MemberData(nameof(Closings))]
    public async Task Only_an_incident_closed_as_harmless_stops_what_was_approved(string status, string? classification, string? comment, string label, bool acts)
    {
        _kit.Incidents.State = new(status, classification, comment, [label]);
        var result = await Run();
        Assert.Equal(acts ? (ActionStatus.Succeeded, null) : (ActionStatus.Skipped, GuardCodes.IncidentClosed), (result.Status, result.ErrorCode));
        Assert.Equal(acts ? 1 : 0, _kit.Audit.Records.Count(r => r.Decision != "skip:incident-closed"));
        Assert.Equal(acts ? 0 : 1, _kit.Audit.Records.Count(r => r.Decision == "skip:incident-closed" && r.ApprovedBy == Kit.ApproverUpn));
    }

    [Fact]
    public async Task Containment_goes_ahead_when_nobody_can_tell()
    {
        _kit.Incidents.State = null;
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
    }

    /// <summary>Null: the run began before the kit kept the status.</summary>
    [Theory]
    [InlineData("Closed")]
    [InlineData(null)]
    public async Task A_playbook_somebody_ran_on_a_closed_incident_does_what_was_approved(string? statusThen)
    {
        _kit.Incidents.State = FalsePositive;
        Assert.Equal(ActionStatus.Succeeded, (await Run(statusThen: statusThen)).Status);
    }

    [Fact]
    public async Task Steps_that_need_no_approval_and_notes_on_the_incident_arent_held_up()
    {
        _kit.Incidents.State = FalsePositive;
        Assert.Equal(ActionStatus.Succeeded, (await Run(Disable with { ActionName = ActionNames.RevokeSessions, Mode = ActionMode.Auto }, approvedBy: null)).Status);
        Assert.Equal(ActionStatus.Succeeded, (await Run(new(ActionNames.TagIncident, TargetKind.Incident, Kit.IncidentArmId, ActionMode.Auto, "Because",
            new Dictionary<string, string> { [TagIncidentAction.TagsParameter] = "x" }))).Status);
    }

    [Fact]
    public async Task Undo_works_on_a_closed_incident()
    {
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        _kit.Incidents.State = FalsePositive;
        var done = Assert.Single(await _kit.History.ListAsync(Kit.IncidentArmId, default));
        Assert.Equal(ActionStatus.Succeeded, (await Run(Disable with { Undo = done })).Status);
    }

    /// <summary>The same as for a JSON playbook that's switched off (JsonPlaybookRunTests).</summary>
    [Fact]
    public async Task A_quick_win_that_was_switched_off_does_nothing_more()
    {
        _kit.Config.QuickWins[Soar.Core.Model.QuickWins.RiskySignIn] = false;
        var result = await Run();
        Assert.Equal((ActionStatus.Skipped, GuardCodes.PlaybookOff), (result.Status, result.ErrorCode));
        Assert.Empty(_kit.Identity.Calls);
        Assert.Single(_kit.Audit.Records, r => r.Decision == "skip:playbook-off" && r.ApprovedBy == Kit.ApproverUpn);
    }

    [Fact]
    public async Task Switching_it_off_doesnt_hide_what_was_done_or_stop_undo()
    {
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        _kit.Config.QuickWins[Soar.Core.Model.QuickWins.RiskySignIn] = false;
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        Assert.Single(_kit.Identity.Calls);
        var done = Assert.Single(await _kit.History.ListAsync(Kit.IncidentArmId, default));
        Assert.Equal(ActionStatus.Succeeded, (await Run(Disable with { Undo = done })).Status);
    }

    /// <summary>The app stopped after disabling the account, and the incident was closed before the step was tried again.</summary>
    [Fact]
    public async Task What_was_done_already_isnt_reported_as_not_done()
    {
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        _kit.Incidents.State = FalsePositive;
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        Assert.Single(_kit.Identity.Calls);
    }

    /// <summary>Somebody reversed it by hand, and a day later a new alert asked again. That it was done once doesn't matter now.</summary>
    [Fact]
    public async Task What_was_done_long_ago_isnt_done_again()
    {
        Assert.Equal(ActionStatus.Succeeded, (await Run()).Status);
        _kit.Incidents.State = FalsePositive;
        _kit.Time.Advance(TimeSpan.FromHours(25));
        Assert.Equal(GuardCodes.IncidentClosed, (await Run()).ErrorCode);
    }

    /// <summary>The app stopped after Graph had disabled the account, and before that was written down.</summary>
    [Theory]
    [InlineData("corr", true)]
    [InlineData("another run", false)]
    public async Task What_this_run_had_begun_is_finished(string startedBy, bool finishes)
    {
        _kit.Incidents.State = FalsePositive;
        await _kit.Idempotency.SetAsync(IdempotencyKey.Compute(Kit.IncidentArmId, ActionNames.DisableUser + ":trying", Kit.AliceId),
            new(ActionResult.Succeeded("trying", startedBy), _kit.Time.GetUtcNow()), default);
        Assert.Equal(finishes ? null : GuardCodes.IncidentClosed, (await Run()).ErrorCode);
        Assert.Equal(finishes ? 1 : 0, (await _kit.History.ListAsync(Kit.IncidentArmId, default)).Count);
    }

    [Fact]
    public async Task Approvers_can_be_asked_again_when_the_incident_comes_back()
    {
        var input = new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "corr") { InstanceId = "inst" };
        async Task<bool> Asks(string instance) =>
            (await _kit.Workflow.PlanAsync(input with { InstanceId = instance }, default)).Plan.Steps.Any(s => s.ActionName == ActionNames.DisableUser);

        Assert.True(await Asks("inst"));
        Assert.False(await Asks("later"));
        _kit.Incidents.State = FalsePositive;
        Assert.Equal(GuardCodes.IncidentClosed, (await Run()).ErrorCode);
        Assert.True(await Asks("later"));
    }
}
