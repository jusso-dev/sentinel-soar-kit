using NSubstitute;
using Soar.Core.Actions;
using Soar.Core.Actions.Users;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

/// <summary>The shared pipeline in ResponseActionBase (DESIGN.md 11.3 and 11.4).</summary>
public class ResponseActionPipelineTests
{
    private readonly Kit _kit = new();

    private IResponseAction Revoke => _kit.Actions.Find(ActionNames.RevokeSessions);
    private IResponseAction Disable => _kit.Actions.Find(ActionNames.DisableUser);

    [Fact]
    public async Task Enforce_runs_auto_action_and_writes_one_audit_row()
    {
        var result = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal([$"revoke:{Kit.AliceId}"], _kit.Identity.Calls);
        var row = Assert.Single(_kit.Audit.Records);
        Assert.Equal(ActionNames.RevokeSessions, row.Action);
        Assert.Equal("execute", row.Decision);
        Assert.Equal("Succeeded", row.Result);
        Assert.Equal("Enforce", row.Mode);
        Assert.Equal("corr-1", row.CorrelationId);
        Assert.Equal("abc1234", row.GitSha);
        Assert.Equal(IdempotencyKey.Compute(Kit.IncidentArmId, ActionNames.RevokeSessions, Kit.AliceId), row.IdempotencyKey);
        Assert.Equal(_kit.Time.GetUtcNow(), row.TimeGenerated);
    }

    [Fact]
    public async Task DryRun_calls_nothing_but_still_audits()
    {
        _kit.Config.Mode = SoarMode.DryRun;

        var result = await Disable.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.DryRun, result.Status);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal("dry-run", Assert.Single(_kit.Audit.Records).Decision);
    }

    [Fact]
    public async Task DryRun_still_runs_guards_so_would_have_rows_are_honest()
    {
        _kit.Config.Mode = SoarMode.DryRun;

        var result = await Revoke.ExecuteAsync(Kit.Request(Kit.BreakGlassId), default);

        Assert.Equal(ActionStatus.Skipped, result.Status);
        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
    }

    [Fact]
    public async Task Off_does_nothing_and_skips_guards()
    {
        _kit.Config.Mode = SoarMode.Off;

        var result = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Disabled, result.Status);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal(0, _kit.Directory.Lookups);
        Assert.Equal("disabled", Assert.Single(_kit.Audit.Records).Decision);
    }

    [Fact]
    public async Task Per_action_switch_disables_only_that_action()
    {
        _kit.Config.Actions["RevokeSessions"] = new ActionSwitch { Enabled = false };

        var revoke = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        var confirm = await _kit.Actions.Find(ActionNames.ConfirmCompromised).ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Disabled, revoke.Status);
        Assert.Equal(ActionStatus.Succeeded, confirm.Status);
    }

    [Fact]
    public async Task Repeat_call_is_a_no_op()
    {
        var first = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        var second = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId) with { CorrelationId = "later" }, default);

        Assert.Equal(ActionStatus.Succeeded, first.Status);
        Assert.Equal(ActionStatus.Duplicate, second.Status);
        Assert.Single(_kit.Identity.Calls);
        Assert.Equal(["execute", "duplicate"], _kit.Audit.Records.Select(r => r.Decision));
    }

    [Fact]
    public async Task Same_action_on_another_incident_is_not_a_duplicate()
    {
        await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        var other = Kit.Request(Kit.AliceId) with { IncidentArmId = Kit.IncidentArmId[..^1] + "2" };

        var result = await Revoke.ExecuteAsync(other, default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal(2, _kit.Identity.Calls.Count);
    }

    [Fact]
    public async Task Failed_action_is_not_recorded_so_a_retry_can_run()
    {
        _kit.Identity.ThrowOnCall = new HttpRequestException("503");
        var failed = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        _kit.Identity.ThrowOnCall = null;
        var retried = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Failed, failed.Status);
        Assert.Equal(nameof(HttpRequestException), failed.ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, retried.Status);
        Assert.Equal("Failed", _kit.Audit.Records[0].Result);
    }

    [Fact]
    public async Task Protected_target_is_refused_and_no_api_is_called()
    {
        var result = await Disable.ExecuteAsync(Kit.Request(Kit.GlobalAdminId, approvedBy: Kit.ApproverUpn), default);

        Assert.Equal(ActionStatus.Skipped, result.Status);
        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal("skip:protected", Assert.Single(_kit.Audit.Records).Decision);
    }

    [Fact]
    public async Task Approval_gated_action_never_runs_without_an_approver()
    {
        var result = await Disable.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Skipped, result.Status);
        Assert.Equal(GuardCodes.ApprovalRequired, result.ErrorCode);
        Assert.Empty(_kit.Identity.Calls);
    }

    [Fact]
    public async Task ApprovalOnly_mode_needs_an_approver_even_for_auto_actions()
    {
        _kit.Config.Mode = SoarMode.ApprovalOnly;

        var without = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        var with = await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId, approvedBy: Kit.ApproverUpn), default);

        Assert.Equal(GuardCodes.ApprovalRequired, without.ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, with.Status);
        Assert.Equal(Kit.ApproverUpn, _kit.Audit.Records[1].ApprovedBy);
    }

    [Fact]
    public async Task Audit_failure_does_not_hide_the_result()
    {
        var audit = Substitute.For<Core.Audit.IAuditSink>();
        audit.WriteAsync(default!, default).ReturnsForAnyArgs(Task.FromException(new InvalidOperationException("DCE down")));
        var services = _kit.Services with { Audit = audit };
        var action = new RevokeSessionsAction(services, _kit.IdentityGuard, _kit.Identity);

        var result = await action.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
    }

    [Fact]
    public async Task Idempotency_lookup_failure_runs_nothing_and_is_audited()
    {
        var store = Substitute.For<IIdempotencyStore>();
        store.GetAsync(default!, default).ReturnsForAnyArgs(Task.FromException<DoneAction?>(new InvalidOperationException("table down")));
        var action = new RevokeSessionsAction(_kit.Services with { Idempotency = store }, _kit.IdentityGuard, _kit.Identity);

        var result = await action.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal((ActionStatus.Failed, "idempotency-error"), (result.Status, result.ErrorCode));
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Equal("error", Assert.Single(_kit.Audit.Records).Decision);
    }

    [Fact]
    public async Task Idempotency_write_failure_keeps_the_success_and_audits_it()
    {
        var store = Substitute.For<IIdempotencyStore>();
        store.TryClaimAsync(default!, default!, default, default, default).ReturnsForAnyArgs(true);
        store.SetAsync(default!, default!, default).ReturnsForAnyArgs(Task.FromException(new InvalidOperationException("table down")));
        var action = new RevokeSessionsAction(_kit.Services with { Idempotency = store }, _kit.IdentityGuard, _kit.Identity);

        var result = await action.ExecuteAsync(Kit.Request(Kit.AliceId), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal("Succeeded", Assert.Single(_kit.Audit.Records).Result);
    }

    [Fact]
    public async Task Claim_is_released_when_post_claim_lookup_fails_or_execution_is_cancelled()
    {
        var store = Substitute.For<IIdempotencyStore>();
        var calls = 0;
        store.GetAsync(default!, default).ReturnsForAnyArgs(_ =>
            ++calls == 1 ? Task.FromResult<DoneAction?>(null) : Task.FromException<DoneAction?>(new InvalidOperationException("table blip")));
        store.TryClaimAsync(default!, default!, default, default, default).ReturnsForAnyArgs(true);
        var action = new RevokeSessionsAction(_kit.Services with { Idempotency = store }, _kit.IdentityGuard, _kit.Identity);

        var failed = await action.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        Assert.Equal((ActionStatus.Failed, "idempotency-error"), (failed.Status, failed.ErrorCode));
        await store.Received(1).ReleaseAsync(Arg.Any<string>(), "corr-1", CancellationToken.None);

        var store2 = Substitute.For<IIdempotencyStore>();
        store2.TryClaimAsync(default!, default!, default, default, default).ReturnsForAnyArgs(true);
        _kit.Identity.ThrowOnCall = new OperationCanceledException();
        var action2 = new RevokeSessionsAction(_kit.Services with { Idempotency = store2 }, _kit.IdentityGuard, _kit.Identity);

        await Assert.ThrowsAsync<OperationCanceledException>(() => action2.ExecuteAsync(Kit.Request(Kit.AliceId), default));
        await store2.Received(1).ReleaseAsync(Arg.Any<string>(), "corr-1", CancellationToken.None);
    }

    [Fact]
    public async Task Mode_is_read_per_call_so_the_kill_switch_takes_effect_immediately()
    {
        await Revoke.ExecuteAsync(Kit.Request(Kit.AliceId), default);
        _kit.Config.Mode = SoarMode.Off;

        var result = await Revoke.ExecuteAsync(Kit.Request(Kit.BobId), default);

        Assert.Equal(ActionStatus.Disabled, result.Status);
        Assert.Single(_kit.Identity.Calls);
    }

    [Theory]
    [InlineData(SoarMode.Off, ActionStatus.Disabled)]
    [InlineData(SoarMode.DryRun, ActionStatus.DryRun)]
    [InlineData(SoarMode.Enforce, ActionStatus.Succeeded)]
    public async Task Rollback_respects_the_kill_switch(SoarMode mode, ActionStatus expected)
    {
        _kit.Config.Mode = mode;
        var record = new ActionRecord(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "corr-2");

        var result = await Disable.RollbackAsync(record, default);

        Assert.Equal(expected, result.Status);
        Assert.Equal("disable-user:rollback", Assert.Single(_kit.Audit.Records).Action);
    }
}

public class IdempotencyKeyTests
{
    [Fact]
    public void Is_lower_hex_sha256() =>
        Assert.Matches("^[0-9a-f]{64}$", IdempotencyKey.Compute("a", "b", "c"));

    [Fact]
    public void Is_case_insensitive_for_incident_and_target() =>
        Assert.Equal(IdempotencyKey.Compute("/SUBS/X", "revoke-sessions", "ALICE@CONTOSO.COM"),
            IdempotencyKey.Compute("/subs/x", "revoke-sessions", "alice@contoso.com"));

    [Fact]
    public void Field_boundaries_matter() =>
        Assert.NotEqual(IdempotencyKey.Compute("ab", "c", "d"), IdempotencyKey.Compute("a", "bc", "d"));
}

public class ActionNamesTests
{
    [Theory]
    [InlineData("isolate-device", "IsolateDevice")]
    [InlineData("revoke-sessions", "RevokeSessions")]
    [InlineData("run-av-scan", "RunAvScan")]
    public void ToConfigKey(string name, string expected) => Assert.Equal(expected, ActionNames.ToConfigKey(name));

    [Fact]
    public void Every_registered_action_has_a_unique_name()
    {
        var kit = new Kit();
        var names = new[]
        {
            ActionNames.RevokeSessions, ActionNames.DisableUser, ActionNames.ConfirmCompromised, ActionNames.IsolateDevice,
            ActionNames.RunAvScan, ActionNames.CollectPackage, ActionNames.BlockIndicator, ActionNames.SoftDeleteEmail,
        };
        Assert.All(names, n => Assert.True(kit.Actions.TryGet(n, out _), n));
        Assert.Throws<KeyNotFoundException>(() => kit.Actions.Find("format-c"));
    }
}
