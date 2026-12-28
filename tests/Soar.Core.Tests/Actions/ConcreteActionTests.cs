using Soar.Core.Abstractions;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Indicators;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

public class UserActionTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Disable_user_with_approval_disables_and_rollback_re_enables()
    {
        var action = _kit.Actions.Find(ActionNames.DisableUser);
        Assert.Equal(ActionMode.RequiresApproval, action.DefaultMode);

        var result = await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        var rollback = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.AliceId, null, "c"), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal(ActionStatus.Succeeded, rollback.Status);
        Assert.Equal([$"enabled=False:{Kit.AliceId}", $"enabled=True:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    [Fact]
    public async Task Confirm_compromised_resolves_upn_to_object_id()
    {
        var action = _kit.Actions.Find(ActionNames.ConfirmCompromised);

        var result = await action.ExecuteAsync(Kit.Request(Kit.AliceUpn), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal(Kit.AliceId, result.ExternalId);
        Assert.Equal([$"confirm:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    [Fact]
    public async Task Confirm_compromised_rollback_dismisses_risk()
    {
        var action = _kit.Actions.Find(ActionNames.ConfirmCompromised);
        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.AliceUpn, Kit.AliceId, "c"), default);
        Assert.Equal([$"dismiss:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    /// <summary>Undo would dismiss the administrator's verdict.</summary>
    [Fact]
    public async Task A_user_an_administrator_confirmed_is_left_alone()
    {
        _kit.Identity.Confirmed.Add(Kit.AliceId);
        var result = await _kit.Actions.Find(ActionNames.ConfirmCompromised).ExecuteAsync(Kit.Request(Kit.AliceUpn), default);

        Assert.Equal((ActionStatus.Skipped, GuardCodes.AlreadySet), (result.Status, result.ErrorCode));
        Assert.Empty(_kit.Identity.Calls);
        Assert.Empty(await _kit.History.ListAsync(Kit.IncidentArmId, default));
    }

    [Fact]
    public async Task Revoke_sessions_has_no_rollback()
    {
        var action = _kit.Actions.Find(ActionNames.RevokeSessions);
        var result = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.AliceId, null, "c"), default);
        Assert.Equal(ActionStatus.Skipped, result.Status);
        Assert.Empty(_kit.Identity.Calls);
    }

    [Theory]
    [InlineData(ActionNames.RevokeSessions)]
    [InlineData(ActionNames.DisableUser)]
    [InlineData(ActionNames.ConfirmCompromised)]
    public async Task Every_user_action_refuses_every_kind_of_protected_identity(string name)
    {
        var action = _kit.Actions.Find(name);
        // UPN pattern + group, group only (by ID and UPN), protected role only.
        foreach (var target in new[] { Kit.BreakGlassId, Kit.BreakGlassUpn, Kit.ServiceAccountId, Kit.ServiceAccountUpn, Kit.GlobalAdminId })
        {
            var result = await action.ExecuteAsync(Kit.Request(target, Kit.ApproverUpn), default);
            Assert.Equal(GuardCodes.Protected, result.ErrorCode);
        }

        Assert.Equal(0, _kit.ResponseCalls);
    }
}

public class DeviceActionTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Isolate_defaults_to_full_isolation()
    {
        var result = await _kit.Actions.Find(ActionNames.IsolateDevice).ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn), default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.StartsWith("ma-", result.ExternalId, StringComparison.Ordinal);
        Assert.Equal([$"isolate:Full:{Kit.Workstation}"], _kit.Defender.Calls);
    }

    [Fact]
    public async Task Isolate_supports_selective()
    {
        var parameters = new Dictionary<string, string> { ["isolationType"] = "selective" };
        await _kit.Actions.Find(ActionNames.IsolateDevice).ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn, parameters), default);
        Assert.Equal([$"isolate:Selective:{Kit.Workstation}"], _kit.Defender.Calls);
    }

    [Fact]
    public async Task Isolate_rollback_releases_the_device()
    {
        var action = _kit.Actions.Find(ActionNames.IsolateDevice);
        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, Kit.Workstation, "ma-1", "c"), default);
        Assert.Equal([$"unisolate:{Kit.Workstation}"], _kit.Defender.Calls);
    }

    /// <summary>First what became of the action itself, then what the answer to cancelling it says.</summary>
    [Theory]
    [InlineData(ActionNames.IsolateDevice, "Pending", "Cancelled", ActionStatus.Succeeded, true)]
    [InlineData(ActionNames.RestrictAppExecution, "Pending", "Cancelled", ActionStatus.Succeeded, true)]
    [InlineData(ActionNames.IsolateDevice, "Pending", "InProgress", ActionStatus.Failed, true)] // too late, the device has begun
    [InlineData(ActionNames.IsolateDevice, "InProgress", null, ActionStatus.Failed, false)]
    [InlineData(ActionNames.IsolateDevice, "Succeeded", null, ActionStatus.Failed, false)]
    [InlineData(ActionNames.IsolateDevice, "Cancelled", null, ActionStatus.Succeeded, false)] // somebody did that in the portal
    [InlineData(ActionNames.IsolateDevice, null, null, ActionStatus.Failed, false)]
    public async Task A_release_defender_refuses_calls_off_what_has_not_started(string name, string? status, string? afterCancel, ActionStatus expected, bool cancels)
    {
        _kit.Defender.ThrowOnRelease = new InvalidOperationException("Action is already in progress");
        _kit.Defender.StatusOnLook = look => look == 1 ? status : afterCancel;
        var record = new ActionRecord(Kit.IncidentArmId, name, Kit.Workstation, "ma-1", "c", Key: "k");
        await _kit.History.AddAsync(record, default);

        var result = await _kit.Actions.Find(name).RollbackAsync(record, default, Kit.ApproverUpn);

        Assert.Equal(expected, result.Status);
        Assert.Equal(cancels ? ["cancel:ma-1"] : [], _kit.Defender.Calls);
        Assert.Equal(expected == ActionStatus.Succeeded ? 0 : 1, (await _kit.History.ListAsync(Kit.IncidentArmId, default)).Count);
    }

    /// <summary>Defender refuses a second isolation while one is under way. What it says about the first decides what that means.</summary>
    [Theory]
    [InlineData("Succeeded", null, ActionStatus.Skipped)]
    [InlineData("Succeeded", "Succeeded", ActionStatus.Failed)] // released again since, so it isn't isolated
    [InlineData("Failed", null, ActionStatus.Failed)]
    [InlineData(null, null, ActionStatus.Failed)]
    [InlineData("throws", null, ActionStatus.Failed)]
    public async Task A_refused_isolation_is_only_a_failure_when_the_device_isnt_isolated(string? isolate, string? release, ActionStatus expected)
    {
        _kit.Defender.ThrowOnIsolate = new InvalidOperationException("Action is already in progress");
        _kit.Defender.RecentAction = type => type == MachineActionTypes.Unisolate ? release
            : isolate == "throws" ? throw new HttpRequestException("429") : isolate;

        var result = await _kit.Actions.Find(ActionNames.IsolateDevice).ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn), default);

        Assert.Equal(expected, result.Status);
        // When the kit can't look, Defender's own words are what's reported.
        Assert.Contains(expected == ActionStatus.Failed ? "already in progress" : "already pending", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Isolate_without_approval_is_refused()
    {
        var result = await _kit.Actions.Find(ActionNames.IsolateDevice).ExecuteAsync(Kit.Request(Kit.Workstation), default);
        Assert.Equal(GuardCodes.ApprovalRequired, result.ErrorCode);
        Assert.Empty(_kit.Defender.Calls);
    }

    [Fact]
    public async Task Pending_action_of_the_same_type_is_not_stacked()
    {
        _kit.Defender.Pending.Add((Kit.Workstation, MachineActionTypes.Isolate));

        var result = await _kit.Actions.Find(ActionNames.IsolateDevice).ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn), default);

        Assert.Equal(GuardCodes.AlreadyPending, result.ErrorCode);
        Assert.Empty(_kit.Defender.Calls);
    }

    [Theory]
    [InlineData(ActionNames.RunAvScan, "scan")]
    [InlineData(ActionNames.CollectPackage, "collect")]
    public async Task Scan_and_collect_run_automatically(string name, string call)
    {
        var action = _kit.Actions.Find(name);
        Assert.Equal(ActionMode.Auto, action.DefaultMode);
        var result = await action.ExecuteAsync(Kit.Request(Kit.Workstation), default);
        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal([$"{call}:{Kit.Workstation}"], _kit.Defender.Calls);
    }

    [Theory]
    [InlineData(ActionNames.IsolateDevice)]
    [InlineData(ActionNames.RunAvScan)]
    [InlineData(ActionNames.CollectPackage)]
    public async Task Every_device_action_refuses_protected_devices(string name)
    {
        var action = _kit.Actions.Find(name);
        foreach (var target in new[] { Kit.DomainController, Kit.TaggedServer })
        {
            Assert.Equal(GuardCodes.Protected, (await action.ExecuteAsync(Kit.Request(target, Kit.ApproverUpn), default)).ErrorCode);
        }

        Assert.Empty(_kit.Defender.Calls);
    }
}

public class BlockIndicatorActionTests
{
    private readonly Kit _kit = new();

    private static Dictionary<string, string> Type(IndicatorType t) => new() { [BlockIndicatorAction.IndicatorTypeParameter] = t.ToString() };

    [Theory]
    [InlineData(IndicatorType.FileSha256, ActionMode.Auto)]
    [InlineData(IndicatorType.FileSha1, ActionMode.Auto)]
    [InlineData(IndicatorType.FileMd5, ActionMode.Auto)]
    [InlineData(IndicatorType.Url, ActionMode.Auto)]
    [InlineData(IndicatorType.IpAddress, ActionMode.RequiresApproval)]
    [InlineData(IndicatorType.DomainName, ActionMode.RequiresApproval)]
    public void Mode_depends_on_indicator_type(IndicatorType type, ActionMode expected)
    {
        var action = _kit.Actions.Find(ActionNames.BlockIndicator);
        Assert.Equal(expected, action.ModeFor(Kit.Request("x", parameters: Type(type))));
    }

    [Fact]
    public async Task Hash_is_blocked_and_remediated_with_30_day_expiry()
    {
        const string hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(Kit.Request(hash, parameters: Type(IndicatorType.FileSha256)), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal("ind-1", result.ExternalId);
        var submitted = Assert.Single(_kit.Defender.Indicators);
        Assert.True(submitted.Remediate);
        Assert.Equal(_kit.Time.GetUtcNow().AddDays(30), submitted.ExpiresAt);
        Assert.Contains(Kit.IncidentArmId, submitted.Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ip_needs_approval_and_is_block_only()
    {
        var action = _kit.Actions.Find(ActionNames.BlockIndicator);
        var request = Kit.Request("198.51.100.23", parameters: Type(IndicatorType.IpAddress));

        Assert.Equal(GuardCodes.ApprovalRequired, (await action.ExecuteAsync(request, default)).ErrorCode);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(request with { ApprovedBy = Kit.ApproverUpn }, default)).Status);
        Assert.False(Assert.Single(_kit.Defender.Indicators).Remediate);
    }

    [Fact]
    public async Task Allowlisted_indicator_is_never_blocked()
    {
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator)
            .ExecuteAsync(Kit.Request("10.1.2.3", Kit.ApproverUpn, Type(IndicatorType.IpAddress)), default);
        Assert.Equal(GuardCodes.Allowlisted, result.ErrorCode);
        Assert.Empty(_kit.Defender.Indicators);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Banana")]
    [InlineData("0")]
    [InlineData("99")]
    public async Task Missing_or_unknown_type_is_refused(string? type)
    {
        var parameters = type is null ? null : new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = type };
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(Kit.Request("198.51.100.23", Kit.ApproverUpn, parameters), default);
        Assert.Equal(GuardCodes.InvalidTarget, result.ErrorCode);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(999, 365)]
    public async Task Indicator_expiry_days_are_clamped_to_valid_range(int configured, int expected)
    {
        _kit.Config.Indicators.ExpiryDays = configured;
        const string hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(Kit.Request(hash, parameters: Type(IndicatorType.FileSha256)), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        Assert.Equal(_kit.Time.GetUtcNow().AddDays(expected), Assert.Single(_kit.Defender.Indicators).ExpiresAt);
    }

    [Fact]
    public async Task Rollback_deletes_the_recorded_indicator()
    {
        var action = _kit.Actions.Find(ActionNames.BlockIndicator);
        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, "x", "ind-7", "c"), default);
        Assert.Equal(["delete-indicator:ind-7"], _kit.Defender.Calls);
    }

    [Fact]
    public async Task Rollback_without_indicator_id_does_nothing()
    {
        var action = _kit.Actions.Find(ActionNames.BlockIndicator);
        var result = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, "x", null, "c"), default);
        Assert.Equal(ActionStatus.Skipped, result.Status);
        Assert.Empty(_kit.Defender.Calls);
    }
}

public class SoftDeleteEmailActionTests
{
    private const string MessageId = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
    private readonly Kit _kit = new();

    private static Dictionary<string, string> Recipients(string value) => new() { [SoftDeleteEmailAction.RecipientsParameter] = value };

    [Fact]
    public async Task Soft_deletes_for_every_recipient()
    {
        var result = await _kit.Actions.Find(ActionNames.SoftDeleteEmail)
            .ExecuteAsync(Kit.Request(MessageId, parameters: Recipients("a@contoso.com, b@contoso.com,a@contoso.com")), default);

        Assert.Equal(ActionStatus.Succeeded, result.Status);
        var call = Assert.Single(_kit.Email.Calls);
        Assert.Equal(EmailRemediationAction.SoftDelete, call.Action);
        Assert.Equal(["a@contoso.com", "b@contoso.com"], call.Recipients);
    }

    [Fact]
    public async Task Rollback_moves_back_to_inbox()
    {
        var action = _kit.Actions.Find(ActionNames.SoftDeleteEmail);
        await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, MessageId, null, "c", Recipients("a@contoso.com")), default);
        Assert.Equal(EmailRemediationAction.MoveToInbox, Assert.Single(_kit.Email.Calls).Action);
    }

    [Theory]
    [InlineData("not-a-guid", "a@contoso.com")]
    [InlineData(MessageId, "")]
    [InlineData(MessageId, "a@contoso.com,not an address")]
    public async Task Invalid_message_or_recipients_are_refused(string messageId, string recipients)
    {
        var result = await _kit.Actions.Find(ActionNames.SoftDeleteEmail).ExecuteAsync(Kit.Request(messageId, parameters: Recipients(recipients)), default);
        Assert.Equal(GuardCodes.InvalidTarget, result.ErrorCode);
        Assert.Empty(_kit.Email.Calls);
    }

    [Theory]
    [InlineData("not-a-guid", "a@contoso.com")]
    [InlineData(MessageId, "a@contoso.com,not an address")]
    public async Task Rollback_refuses_invalid_message_or_recipients(string messageId, string recipients)
    {
        var action = _kit.Actions.Find(ActionNames.SoftDeleteEmail);
        var result = await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, action.Name, messageId, null, "c", Recipients(recipients)), default);
        Assert.Equal((ActionStatus.Skipped, GuardCodes.InvalidTarget), (result.Status, result.ErrorCode));
        Assert.Empty(_kit.Email.Calls);
    }
}
