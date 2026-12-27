using Soar.Core.Security;
using Soar.Testing;

namespace Soar.Core.Tests.Security;

/// <summary>The code-level check behind Easy Auth (DESIGN.md 10.4).</summary>
public class CallerAuthorizerTests
{
    private readonly Kit _kit = new();
    private CallerAuthorizer Authorizer => new(_kit.Options);

    private static string Principal(params (string Type, string Value)[] claims) => Principals.Encode(claims);

    private static string ValidPrincipal() => Principals.LogicApp();

    [Fact]
    public void Logic_app_with_role_in_tenant_is_allowed()
    {
        var check = Authorizer.Check(ValidPrincipal());
        Assert.True(check.Allowed, check.Reason);
        Assert.Equal(Kit.LogicAppId, check.CallerAppId);
    }

    [Fact]
    public void Appid_claim_is_accepted_as_well_as_azp() =>
        Assert.True(Authorizer.Check(Principal(("tid", Kit.TenantId), ("appid", Kit.LogicAppId), ("roles", "Responder.Invoke"))).Allowed);

    [Fact]
    public void Other_tenant_is_refused() =>
        Assert.False(Authorizer.Check(Principal(("tid", Guid.NewGuid().ToString()), ("azp", Kit.LogicAppId), ("roles", "Responder.Invoke"))).Allowed);

    [Fact]
    public void Other_app_is_refused() =>
        Assert.False(Authorizer.Check(Principal(("tid", Kit.TenantId), ("azp", Guid.NewGuid().ToString()), ("roles", "Responder.Invoke"))).Allowed);

    [Fact]
    public void Missing_role_is_refused() =>
        Assert.False(Authorizer.Check(Principal(("tid", Kit.TenantId), ("azp", Kit.LogicAppId), ("roles", "Reader"))).Allowed);

    [Fact]
    public void Role_name_is_case_sensitive() =>
        Assert.False(Authorizer.Check(Principal(("tid", Kit.TenantId), ("azp", Kit.LogicAppId), ("roles", "responder.invoke"))).Allowed);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("!!!not base64!!!")]
    [InlineData("bm90IGpzb24=")]
    [InlineData("e30=")]
    [InlineData("bnVsbA==")]
    [InlineData("W10=")]
    [InlineData("MTIz")]
    public void Missing_or_malformed_principal_is_refused(string? header) => Assert.False(Authorizer.Check(header).Allowed);

    [Fact]
    public void Blank_required_role_refuses_everyone()
    {
        _kit.Config.Callers.RequiredRole = " ";
        Assert.False(Authorizer.Check(ValidPrincipal()).Allowed);
    }

    [Fact]
    public void Unconfigured_tenant_refuses_everyone()
    {
        _kit.Config.TenantId = "";
        Assert.False(Authorizer.Check(ValidPrincipal()).Allowed);
    }

    [Fact]
    public void Empty_allowed_apps_refuses_everyone()
    {
        _kit.Config.Callers.AllowedAppIds.Clear();
        Assert.False(Authorizer.Check(ValidPrincipal()).Allowed);
    }
}
