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
    [InlineData(IndicatorType.FileSha256, "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")]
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
    [InlineData(IndicatorType.FileSha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709")]
    public void Other_values_are_allowed(IndicatorType type, string value) =>
        Assert.True(_kit.AllowlistGuard.Check(type, value).Allowed);

    [Fact]
    public void Invalid_value_is_refused() =>
        Assert.Equal(GuardCodes.InvalidTarget, _kit.AllowlistGuard.Check(IndicatorType.IpAddress, "bad.example").Code);
}
