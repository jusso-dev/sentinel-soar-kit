using Soar.Core.Actions.Devices;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.State;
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

    /// <summary>
    /// The app stopped after writing down that it's done, before Durable heard. The repeat is still this run's own work: called
    /// "already done", nobody would look whether it took effect. Another run's is that run's to follow up.
    /// </summary>
    [Fact]
    public async Task A_step_that_runs_again_after_it_was_done_is_still_this_runs_own()
    {
        var (first, again) = (await Submit(), await Submit());
        Assert.Equal(ActionStatus.Succeeded, first.Result.Status);
        Assert.Equal(first.Result, again.Result);
        Assert.Single(_kit.Defender.Calls, c => c.StartsWith("isolate:", StringComparison.Ordinal));

        // Another step of the same run that wants something else: that wasn't sent, so it isn't called done.
        var selective = Isolate with { Parameters = new Dictionary<string, string> { ["isolationType"] = "Selective" } };
        Assert.Equal(ActionStatus.Duplicate, (await _kit.Workflow.RunStepAsync(new(_run, selective, Kit.ApproverUpn), default)).Status);

        var other = await _kit.Workflow.RunStepAsync(new(_run with { CorrelationId = "other" }, Isolate, Kit.ApproverUpn), default);
        Assert.Equal(ActionStatus.Duplicate, other.Status);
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

    /// <summary>The app stops while the records are being cleared. Whoever looks next has to finish that, and write it down.</summary>
    [Fact]
    public async Task Clearing_the_records_is_finished_when_the_app_stops_halfway()
    {
        _kit.Defender.StatusOnLook = _ => "Failed";
        var submitted = await Submit();
        var request = Request();
        var dying = new IsolateDeviceAction(_kit.Services with { History = new StopsOnRemove(_kit.History) }, _kit.DeviceGuard, _kit.Defender);
        await Assert.ThrowsAsync<OperationCanceledException>(() => dying.ConfirmAsync(request, submitted.Result, default));

        Assert.Equal(GuardCodes.NotApplied, (await Confirm(submitted)).ErrorCode);
        Assert.Empty(await _kit.History.ListAsync(_run.Incident.IncidentArmId, default));
        Assert.Contains(_kit.Audit.Records, r => r is { Action: ActionNames.IsolateDevice, Decision: "confirm", ErrorCode: GuardCodes.NotApplied });
    }

    [Fact]
    public async Task A_failure_is_reported_even_when_it_cant_be_noted()
    {
        _kit.Defender.StatusOnLook = _ => "Failed";
        var submitted = await Submit();
        var readOnly = new IsolateDeviceAction(_kit.Services with { Idempotency = new TakesNoWrites(_kit.Idempotency) }, _kit.DeviceGuard, _kit.Defender);
        Assert.Equal(GuardCodes.NotApplied, (await readOnly.ConfirmAsync(Request(), submitted.Result, default))?.ErrorCode);
    }

    private ActionRequest Request() => new(_run.Incident.IncidentArmId, Isolate.TargetId, Isolate.Reason, Kit.ApproverUpn, _run.CorrelationId, _run.Playbook, Isolate.Parameters, _run.Incident);

    private sealed class StopsOnRemove(IActionHistory real) : IActionHistory
    {
        public Task AddAsync(ActionRecord record, CancellationToken ct) => real.AddAsync(record, ct);
        public Task<IReadOnlyList<ActionRecord>> ListAsync(string incidentArmId, CancellationToken ct) => real.ListAsync(incidentArmId, ct);
        public Task RemoveAsync(ActionRecord record, CancellationToken ct) => throw new OperationCanceledException("The app is stopping.");
    }

    private sealed class TakesNoWrites(IIdempotencyStore real) : IIdempotencyStore
    {
        public Task<DoneAction?> GetAsync(string key, CancellationToken ct) => real.GetAsync(key, ct);
        public Task SetAsync(string key, DoneAction done, CancellationToken ct) => throw new HttpRequestException("Storage is throttling.");
        public Task RemoveAsync(string key, CancellationToken ct) => throw new HttpRequestException("Storage is throttling.");
        public Task<bool> TryClaimAsync(string key, string owner, DateTimeOffset now, DateTimeOffset until, CancellationToken ct) => real.TryClaimAsync(key, owner, now, until, ct);
        public Task ReleaseAsync(string key, string owner, CancellationToken ct) => real.ReleaseAsync(key, owner, ct);
    }
}
