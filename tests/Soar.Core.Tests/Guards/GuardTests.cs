using Microsoft.Extensions.Configuration;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Testing;

namespace Soar.Core.Tests.Guards;

public class GlobTests
{
    [Theory]
    [InlineData("breakglass01@contoso.com", "breakglass*@*", true)]
    [InlineData("BreakGlass01@Contoso.com", "breakglass*@*", true)]
    [InlineData("svc-admin@contoso.com", "*-admin@*", true)]
    [InlineData("alice@contoso.com", "*-admin@*", false)]
    [InlineData("a1@contoso.com", "a?@contoso.com", true)]
    [InlineData("a12@contoso.com", "a?@contoso.com", false)]
    [InlineData("alice@contoso.com", "", false)]
    [InlineData("alice@contoso.com", "*", true)]
    public void IsMatch(string input, string pattern, bool expected) => Assert.Equal(expected, Glob.IsMatch(input, pattern));
}

public class ProtectedIdentityGuardTests
{
    private readonly Kit _kit = new();

    [Theory]
    [InlineData(Kit.AliceId)]
    [InlineData(Kit.AliceUpn)]
    public async Task Ordinary_user_is_allowed(string target)
    {
        var result = await _kit.IdentityGuard.CheckAsync(target, default);
        Assert.True(result.Allowed);
    }

    [Theory]
    [InlineData(Kit.BreakGlassId)]
    [InlineData(Kit.BreakGlassUpn)]
    public async Task Break_glass_account_is_protected(string target)
    {
        var result = await _kit.IdentityGuard.CheckAsync(target, default);
        Assert.False(result.Allowed);
        Assert.Equal(GuardCodes.Protected, result.Code);
    }

    [Fact]
    public async Task Member_of_protected_group_is_protected_even_without_matching_upn()
    {
        _kit.Directory.AddToGroup(Kit.ProtectedGroupId, Kit.AliceId);
        var result = await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default);
        Assert.Equal(GuardCodes.Protected, result.Code);
        Assert.Contains("group", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Global_administrator_is_protected()
    {
        var result = await _kit.IdentityGuard.CheckAsync(Kit.GlobalAdminId, default);
        Assert.Equal(GuardCodes.Protected, result.Code);
        Assert.Contains("role", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Upn_pattern_is_checked_against_the_directory_upn_when_target_is_an_object_id()
    {
        _kit.Directory.AddUser("eeeeeeee-1111-2222-3333-444444444444", "ops-admin@contoso.com");
        var result = await _kit.IdentityGuard.CheckAsync("eeeeeeee-1111-2222-3333-444444444444", default);
        Assert.Equal(GuardCodes.Protected, result.Code);
    }

    [Fact]
    public async Task Upn_pattern_match_needs_no_directory_lookup()
    {
        var result = await _kit.IdentityGuard.CheckAsync("breakglass99@contoso.com", default);
        Assert.Equal(GuardCodes.Protected, result.Code);
        Assert.Equal(0, _kit.Directory.Lookups);
    }

    [Fact]
    public async Task Unknown_user_is_refused()
    {
        var result = await _kit.IdentityGuard.CheckAsync("nobody@contoso.com", default);
        Assert.Equal(GuardCodes.NotFound, result.Code);
    }

    [Fact]
    public async Task Invalid_target_is_refused_without_lookup()
    {
        var result = await _kit.IdentityGuard.CheckAsync("alice' or 1==1", default);
        Assert.Equal(GuardCodes.InvalidTarget, result.Code);
        Assert.Equal(0, _kit.Directory.Lookups);
    }

    [Fact]
    public async Task Fails_closed_when_the_directory_errors()
    {
        _kit.Directory.ThrowOnLookup = new HttpRequestException("Graph down");
        var result = await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default);
        Assert.False(result.Allowed);
        Assert.Equal(GuardCodes.GuardError, result.Code);
    }

    [Fact]
    public async Task Fails_closed_when_protected_group_is_not_configured()
    {
        _kit.Config.ProtectedIdentities.GroupId = "";
        var result = await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default);
        Assert.Equal(GuardCodes.Misconfigured, result.Code);
    }

    [Fact]
    public async Task Cancellation_is_not_swallowed()
    {
        _kit.Directory.ThrowOnLookup = new OperationCanceledException();
        await Assert.ThrowsAsync<OperationCanceledException>(() => _kit.IdentityGuard.CheckAsync(Kit.AliceId, default));
    }

    [Fact]
    public void Default_protected_roles_include_global_and_privileged_role_admin()
    {
        var options = new ProtectedIdentityOptions();
        Assert.Contains(DefaultProtectedRoles.GlobalAdministrator, options.RoleTemplateIds);
        Assert.Contains(DefaultProtectedRoles.PrivilegedRoleAdministrator, options.RoleTemplateIds);
    }

    /// <summary>It looks like any user, and disabling it stops sync for the whole organisation.</summary>
    [Theory]
    [InlineData(DefaultProtectedRoles.DirectorySynchronizationAccounts)]
    [InlineData(DefaultProtectedRoles.OnPremisesDirectorySyncAccount)]
    public async Task The_account_that_syncs_the_directory_is_protected_whatever_the_configuration(string role)
    {
        _kit.Directory.AddRole(Kit.AliceId, role.ToUpperInvariant());
        _kit.Config.ProtectedIdentities.RoleTemplateIds = [];
        var result = await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default);
        Assert.Equal(GuardCodes.Protected, result.Code);
        Assert.Contains("syncs the directory", result.Reason, StringComparison.Ordinal);
        // The alert on role assignments uses the other list, and this one isn't an administrator.
        Assert.DoesNotContain(role, DefaultProtectedRoles.All);
    }

    [Fact]
    public async Task Built_in_protected_roles_stay_protected_even_when_configuration_overwrites_role_list()
    {
        // Binding a single RoleTemplateIds:0 setting replaces index 0 of the default list in IConfiguration;
        // the guard must still enforce every built-in protected role in addition to custom IDs.
        var customRole = "11111111-2222-3333-4444-555555555555";
        var config = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Soar:ProtectedIdentities:GroupId"] = Kit.ProtectedGroupId,
                ["Soar:ProtectedIdentities:RoleTemplateIds:0"] = $"  {customRole}  ",
            })
            .Build();
        var bound = new SoarOptions();
        Microsoft.Extensions.Configuration.ConfigurationBinder.Bind(config.GetSection(SoarOptions.SectionName), bound);

        var guard = new ProtectedIdentityGuard(_kit.Directory, new TestOptionsMonitor<SoarOptions>(bound),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ProtectedIdentityGuard>.Instance);

        var adminResult = await guard.CheckAsync(Kit.GlobalAdminId, default);
        Assert.Equal(GuardCodes.Protected, adminResult.Code);

        _kit.Directory.AddRole(Kit.AliceId, customRole);
        var customResult = await guard.CheckAsync(Kit.AliceId, default);
        Assert.Equal(GuardCodes.Protected, customResult.Code);
    }

    [Fact]
    public async Task Blank_directory_upn_fails_closed_when_upn_patterns_are_configured()
    {
        var id = "dddddddd-1111-2222-3333-444444444444";
        _kit.Directory.AddUser(id, "   ");

        var result = await _kit.IdentityGuard.CheckAsync(id, default);

        Assert.False(result.Allowed);
        Assert.Equal(GuardCodes.GuardError, result.Code);
    }

    [Fact]
    public async Task Null_and_whitespace_patterns_or_roles_do_not_crash_guard()
    {
        _kit.Config.ProtectedIdentities.UpnPatterns = ["", "   ", null!, "  breakglass*@*  "];
        _kit.Config.ProtectedIdentities.RoleTemplateIds = [null!, "   "];

        Assert.True((await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default)).Allowed);
        Assert.Equal(GuardCodes.Protected, (await _kit.IdentityGuard.CheckAsync(Kit.GlobalAdminId, default)).Code);

        _kit.Config.ProtectedIdentities.UpnPatterns = null!;
        Assert.True((await _kit.IdentityGuard.CheckAsync(Kit.AliceId, default)).Allowed);
    }
}

public class ProtectedDeviceGuardTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Ordinary_workstation_is_allowed() =>
        Assert.True((await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Allowed);

    [Fact]
    public async Task Device_in_protected_group_is_protected()
    {
        var result = await _kit.DeviceGuard.CheckAsync(Kit.DomainController, default);
        Assert.Equal(GuardCodes.Protected, result.Code);
    }

    [Fact]
    public async Task Device_with_protected_tag_is_protected()
    {
        var result = await _kit.DeviceGuard.CheckAsync(Kit.TaggedServer, default);
        Assert.Equal(GuardCodes.Protected, result.Code);
    }

    [Fact]
    public async Task Named_device_by_id_is_protected()
    {
        _kit.Config.ProtectedDevices.Devices.Add(Kit.Workstation);
        Assert.Equal(GuardCodes.Protected, (await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Code);
    }

    [Fact]
    public async Task Named_device_by_short_host_name_is_protected()
    {
        _kit.Config.ProtectedDevices.Devices.Add("WS-0042");
        Assert.Equal(GuardCodes.Protected, (await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Code);
    }

    [Theory]
    [InlineData(" ws-0042.corp.contoso.com. ")]
    [InlineData(" WS-0042 ")]
    public async Task Named_device_tolerates_whitespace_and_trailing_dns_dot(string configured)
    {
        _kit.Config.ProtectedDevices.Devices.Add(configured);
        Assert.Equal(GuardCodes.Protected, (await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Code);
    }

    [Fact]
    public async Task Unknown_device_is_refused() =>
        Assert.Equal(GuardCodes.NotFound, (await _kit.DeviceGuard.CheckAsync(new string('a', 40), default)).Code);

    [Fact]
    public async Task Invalid_machine_id_is_refused() =>
        Assert.Equal(GuardCodes.InvalidTarget, (await _kit.DeviceGuard.CheckAsync("WS-0042", default)).Code);

    [Fact]
    public async Task Fails_closed_when_defender_errors()
    {
        _kit.Defender.ThrowOnMachineLookup = new HttpRequestException("MDE down");
        Assert.Equal(GuardCodes.GuardError, (await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Code);
    }

    [Fact]
    public async Task Blank_dns_name_fails_closed_when_named_devices_are_configured()
    {
        var noName = "2222222222222222222222222222222222222222";
        _kit.Defender.AddMachine(noName, "   ");
        _kit.Config.ProtectedDevices.Devices.Add("finance-pc");

        var result = await _kit.DeviceGuard.CheckAsync(noName, default);

        Assert.False(result.Allowed);
        Assert.Equal(GuardCodes.GuardError, result.Code);
    }

    [Fact]
    public async Task Trimmed_tags_and_groups_and_null_entries_are_handled_safely()
    {
        _kit.Config.ProtectedDevices.Devices = [null!, "   "];
        _kit.Config.ProtectedDevices.Tags = [null!, "  soar-no-isolate  "];
        _kit.Config.ProtectedDevices.DeviceGroups = [null!, "  Domain Controllers  "];

        Assert.True((await _kit.DeviceGuard.CheckAsync(Kit.Workstation, default)).Allowed);
        Assert.Equal(GuardCodes.Protected, (await _kit.DeviceGuard.CheckAsync(Kit.TaggedServer, default)).Code);
        Assert.Equal(GuardCodes.Protected, (await _kit.DeviceGuard.CheckAsync(Kit.DomainController, default)).Code);
    }

    [Fact]
    public async Task Cancellation_is_not_swallowed()
    {
        _kit.Defender.ThrowOnMachineLookup = new OperationCanceledException();
        await Assert.ThrowsAsync<OperationCanceledException>(() => _kit.DeviceGuard.CheckAsync(Kit.Workstation, default));
    }
}

public class AllowlistGuardTests
{
    private readonly Kit _kit = new();

    [Theory]
    [InlineData(IndicatorType.DomainName, "contoso.com")]
    [InlineData(IndicatorType.DomainName, "mail.contoso.com")]
    [InlineData(IndicatorType.DomainName, "CONTOSO.COM")]
    [InlineData(IndicatorType.Url, "https://login.microsoft.com/x")]
    [InlineData(IndicatorType.IpAddress, "10.20.30.40")]
    [InlineData(IndicatorType.IpAddress, "::ffff:10.20.30.40")]
    [InlineData(IndicatorType.IpAddress, "192.0.2.10")]
    [InlineData(IndicatorType.Url, "http://10.1.1.1/admin")]
    [InlineData(IndicatorType.Url, "http://[::ffff:10.1.1.1]/admin")]
    [InlineData(IndicatorType.FileSha256, "389BD7E131F993AD41018C25BFADC86D4E12A12CB631663F31BA53EC00869233")]
    public void Allowlisted_values_are_refused(IndicatorType type, string value)
    {
        var result = _kit.AllowlistGuard.Check(type, value);
        Assert.Equal(GuardCodes.Allowlisted, result.Code);
    }

    [Theory]
    [InlineData(IndicatorType.DomainName, "notcontoso.com")]
    [InlineData(IndicatorType.DomainName, "contoso.com.evil.example")]
    [InlineData(IndicatorType.Url, "https://evil.example/contoso.com")]
    [InlineData(IndicatorType.IpAddress, "198.51.100.23")]
    [InlineData(IndicatorType.IpAddress, "192.0.2.11")]
    [InlineData(IndicatorType.FileSha1, "66ff8abe7238aa19d0c718e03096f23efc6dce95")]
    public void Other_values_are_allowed(IndicatorType type, string value) =>
        Assert.True(_kit.AllowlistGuard.Check(type, value).Allowed);

    [Fact]
    public void Invalid_value_is_refused() =>
        Assert.Equal(GuardCodes.InvalidTarget, _kit.AllowlistGuard.Check(IndicatorType.IpAddress, "bad.example").Code);

    [Fact]
    public void Leading_dot_domain_whitespace_hash_and_null_entries_are_handled()
    {
        _kit.Config.Allowlist.Domains = [null!, "  ", ".", " .example.org. "];
        _kit.Config.Allowlist.IpRanges = [null!, "  ", "10.0.0.0/8"];
        _kit.Config.Allowlist.FileHashes = [null!, "  389bd7e131f993ad41018c25bfadc86d4e12a12cb631663f31ba53ec00869233  "];

        Assert.Equal(GuardCodes.Allowlisted, _kit.AllowlistGuard.Check(IndicatorType.DomainName, "example.org").Code);
        Assert.Equal(GuardCodes.Allowlisted, _kit.AllowlistGuard.Check(IndicatorType.DomainName, "sub.example.org").Code);
        Assert.Equal(GuardCodes.Allowlisted, _kit.AllowlistGuard.Check(IndicatorType.FileSha256, "389BD7E131F993AD41018C25BFADC86D4E12A12CB631663F31BA53EC00869233").Code);
        Assert.Equal(GuardCodes.InvalidTarget, _kit.AllowlistGuard.Check((IndicatorType)999, "x").Code);

        _kit.Config.Allowlist.Domains = null!;
        _kit.Config.Allowlist.IpRanges = null!;
        _kit.Config.Allowlist.FileHashes = null!;
        Assert.True(_kit.AllowlistGuard.Check(IndicatorType.DomainName, "example.org").Allowed);
        Assert.True(_kit.AllowlistGuard.Check(IndicatorType.IpAddress, "10.0.0.1").Allowed);
        Assert.True(_kit.AllowlistGuard.Check(IndicatorType.FileSha256, "389BD7E131F993AD41018C25BFADC86D4E12A12CB631663F31BA53EC00869233").Allowed);
    }
}

public class PilotAndApprovalHardeningTests
{
    private readonly Kit _kit = new();

    [Fact]
    public async Task Pilot_with_non_guid_user_group_fails_closed_without_calling_graph()
    {
        _kit.Config.Pilot.UserGroupId = "not-a-guid";
        var pilot = new PilotScope(_kit.Directory, _kit.Defender, _kit.Options, Microsoft.Extensions.Logging.Abstractions.NullLogger<PilotScope>.Instance);
        var plan = new Soar.Core.Decisions.ResponsePlan(PlaybookTypes.RespondUser,
            [new(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "r")], []);

        var capped = await pilot.ApplyAsync(plan, default);

        Assert.Equal(SoarMode.DryRun, Assert.Single(capped.Steps).ModeCap);
        Assert.Equal(0, _kit.Directory.Lookups);
    }

    [Fact]
    public async Task Approval_rejects_self_approval_when_responder_upn_alias_matches_step_target()
    {
        // Teams may send an email alias in responderUpn that differs from UserPrincipalName on the directory object.
        var step = new Soar.Core.Decisions.PlannedStep(ActionNames.DisableUser, TargetKind.User, "alias@contoso.com", ActionMode.RequiresApproval, "r");
        var validator = new Soar.Core.Approvals.ApprovalValidator(new AliasDirectory(), _kit.Options,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Soar.Core.Approvals.ApprovalValidator>.Instance);

        var check = await validator.ValidateAsync(new Soar.Core.Approvals.ApprovalDecision(true, "alias@contoso.com"), [step], default);

        Assert.False(check.Valid);
        Assert.Equal(GuardCodes.SelfApproval, check.Code);
    }

    [Fact]
    public async Task Pilot_trims_config_checks_device_tags_handles_errors_and_truncates_long_notes()
    {
        var pilotGroup = "99999999-1111-2222-3333-444444444444";
        _kit.Config.Pilot.UserGroupId = $"  {pilotGroup}  ";
        _kit.Config.Pilot.DeviceTag = "  pilot-ring  ";
        _kit.Directory.AddToGroup(pilotGroup, Kit.AliceId);
        _kit.Defender.AddMachine(Kit.Workstation, "ws-0042.corp.contoso.com", null, " pilot-ring ");

        var pilot = new PilotScope(_kit.Directory, _kit.Defender, _kit.Options, Microsoft.Extensions.Logging.Abstractions.NullLogger<PilotScope>.Instance);
        var steps = new List<Soar.Core.Decisions.PlannedStep>
        {
            new(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "in pilot"),
            new(ActionNames.RunAvScan, TargetKind.Device, Kit.Workstation, ActionMode.Auto, "in pilot"),
            new(ActionNames.RunAvScan, TargetKind.Device, "not-a-machine-id", ActionMode.Auto, "invalid machine"),
            new(ActionNames.RevokeSessions, TargetKind.User, "not-a-user", ActionMode.Auto, "invalid user"),
        };
        for (var i = 0; i < 10; i++)
        {
            steps.Add(new(ActionNames.BlockIndicator, TargetKind.Indicator, $"198.51.100.{i + 1}", ActionMode.Auto, "outside"));
        }

        var capped = await pilot.ApplyAsync(new Soar.Core.Decisions.ResponsePlan(PlaybookTypes.RespondUser, steps, []), default);

        Assert.Null(capped.Steps[0].ModeCap);
        Assert.Null(capped.Steps[1].ModeCap);
        Assert.Equal(SoarMode.DryRun, capped.Steps[2].ModeCap);
        Assert.Equal(SoarMode.DryRun, capped.Steps[3].ModeCap);
        Assert.Contains(capped.Notes, n => n.Contains("and 2 more", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pilot_directory_error_fails_closed_to_dry_run_and_cancellation_propagates()
    {
        _kit.Config.Pilot.UserGroupId = Kit.ApproverGroupId;
        var pilot = new PilotScope(_kit.Directory, _kit.Defender, _kit.Options, Microsoft.Extensions.Logging.Abstractions.NullLogger<PilotScope>.Instance);
        var plan = new Soar.Core.Decisions.ResponsePlan(PlaybookTypes.RespondUser,
            [new(ActionNames.RevokeSessions, TargetKind.User, Kit.AliceId, ActionMode.Auto, "r")], []);

        _kit.Directory.ThrowOnLookup = new HttpRequestException("Graph down");
        var capped = await pilot.ApplyAsync(plan, default);
        Assert.Equal(SoarMode.DryRun, Assert.Single(capped.Steps).ModeCap);

        _kit.Directory.ThrowOnLookup = new OperationCanceledException();
        await Assert.ThrowsAsync<OperationCanceledException>(() => pilot.ApplyAsync(plan, default));
    }

    [Fact]
    public async Task Approval_rejects_grant_self_approval_and_propagates_cancellation()
    {
        var grantStep = new Soar.Core.Decisions.PlannedStep(ActionNames.RevokeOAuthGrant, TargetKind.Grant, "grant1234567890", ActionMode.RequiresApproval, "r",
            new Dictionary<string, string> { [Soar.Core.Actions.Apps.RevokeOAuthGrantAction.PrincipalIdParameter] = Kit.ApproverId });

        var check = await _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), [grantStep], default);
        Assert.Equal(GuardCodes.SelfApproval, check.Code);

        _kit.Directory.ThrowOnLookup = new OperationCanceledException();
        await Assert.ThrowsAsync<OperationCanceledException>(() => _kit.Approvals.ValidateAsync(new(true, Kit.ApproverUpn), [grantStep], default));
    }

    private sealed class AliasDirectory : Soar.Core.Abstractions.IUserDirectory
    {
        public Task<Soar.Core.Abstractions.DirectoryUser?> GetUserAsync(string idOrUpn, CancellationToken ct) =>
            Task.FromResult<Soar.Core.Abstractions.DirectoryUser?>(new(Kit.ApproverId, "approver-primary@contoso.com", true));

        public Task<bool> IsMemberOfGroupAsync(string userId, string groupId, CancellationToken ct) => Task.FromResult(true);

        public Task<IReadOnlyCollection<string>> GetDirectoryRoleTemplateIdsAsync(string userId, CancellationToken ct) =>
            Task.FromResult<IReadOnlyCollection<string>>([]);
    }
}
