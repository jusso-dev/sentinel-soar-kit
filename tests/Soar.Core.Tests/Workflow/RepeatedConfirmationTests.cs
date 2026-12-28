using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// Durable runs an activity again when the app stopped in the middle of it. The first try may have found out that an
/// isolation failed, and cleared the records of it, without anybody hearing.
/// </summary>
public class RepeatedConfirmationTests
{
    private static readonly PlannedStep Isolate = new(ActionNames.IsolateDevice, TargetKind.Device, Kit.Workstation, ActionMode.RequiresApproval, "Because");
    private readonly Kit _kit = new();
    private readonly WorkflowInput _run = new(Fixtures.Incident("device-malware"), PlaybookTypes.RespondDevice, "corr") { InstanceId = "inst" };

    private async Task<StepOutcome> Submit() => new(Isolate, await _kit.Workflow.RunStepAsync(new(_run, Isolate, Kit.ApproverUpn), default), Kit.ApproverUpn);

    private async Task<ActionResult> Confirm(StepOutcome submitted) =>
        Assert.Single(await _kit.Workflow.ConfirmAsync(new(_run, [submitted]), default))!;

    [Fact]
    public async Task Looking_again_still_finds_that_it_failed()
    {
        _kit.Defender.StatusOnLook = _ => "Failed";
        var submitted = await Submit();
        Assert.Equal(ActionStatus.Succeeded, submitted.Result.Status);

        var (first, again) = (await Confirm(submitted), await Confirm(submitted));
        Assert.Equal((ActionStatus.Failed, GuardCodes.NotApplied), (first.Status, first.ErrorCode));
        Assert.Equal(first, again);
        Assert.NotNull(NotDoneCard.For(_run, [submitted with { Result = again }], TimeSpan.FromMinutes(30)));
    }

    /// <summary>Undo calls off an isolation the device hasn't started on, so it ends as Cancelled. That's no failure.</summary>
    [Fact]
    public async Task What_was_undone_is_no_failure()
    {
        var submitted = await Submit();
        var record = Assert.Single(await _kit.History.ListAsync(_run.Incident.IncidentArmId, default));
        Assert.Equal(ActionStatus.Succeeded, (await _kit.Workflow.RunStepAsync(new(_run, Isolate with { Undo = record }, Kit.ApproverUpn), default)).Status);
        _kit.Defender.StatusOnLook = _ => "Cancelled";
        Assert.Equal(GuardCodes.Superseded, (await Confirm(submitted)).ErrorCode);
        Assert.Equal(GuardCodes.Superseded, (await Confirm(submitted)).ErrorCode);
    }

    /// <summary>A later alert isolated the device after the first try failed. Calling it not isolated now would be wrong.</summary>
    [Fact]
    public async Task A_failure_that_was_made_good_since_is_no_news()
    {
        _kit.Defender.StatusOnLook = _ => "Failed";
        var first = await Submit();
        await Confirm(first);
        _kit.Defender.StatusOnLook = _ => "Succeeded";
        var second = await Submit();
        Assert.NotEqual(first.Result.ExternalId, second.Result.ExternalId);
        Assert.Equal(ActionStatus.Succeeded, (await Confirm(second)).Status);
        Assert.Equal(GuardCodes.Superseded, (await Confirm(first)).ErrorCode);
    }
}
