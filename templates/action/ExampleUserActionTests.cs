// STARTER TEMPLATE. Copy to tests/Soar.Core.Tests/Actions/<Name>ActionTests.cs, then rename every Example*/example-* name.
// Guide: docs/extending.md. The three tests every action needs.
using Soar.Core.Actions.Examples;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Actions;

public class ExampleUserActionTests
{
    // Kit is a whole responder over fakes: nothing leaves the test. The fakes record each call they get.
    private readonly Kit _kit = new();

    private static ExampleUserAction Action(Kit kit) => new(kit.Services, kit.IdentityGuard, kit.Identity);

    [Fact]
    public async Task Waits_for_an_approver_and_then_acts()
    {
        var action = Action(_kit);

        Assert.Equal(GuardCodes.ApprovalRequired, (await action.ExecuteAsync(Kit.Request(Kit.AliceId), default)).ErrorCode);
        Assert.Empty(_kit.Identity.Calls);

        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default)).Status);
        Assert.Single(_kit.Identity.Calls);
    }

    [Theory]
    [InlineData(Kit.BreakGlassId)]
    [InlineData(Kit.GlobalAdminId)]
    [InlineData(Kit.ServiceAccountId)]
    public async Task Refuses_a_protected_user_even_when_approved(string user)
    {
        var result = await Action(_kit).ExecuteAsync(Kit.Request(user, Kit.ApproverUpn), default);

        Assert.Equal(GuardCodes.Protected, result.ErrorCode);
        Assert.Empty(_kit.Identity.Calls);
    }

    [Fact]
    public async Task Calls_nothing_in_DryRun()
    {
        var kit = new Kit(SoarMode.DryRun);

        var result = await Action(kit).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);

        Assert.Equal(ActionStatus.DryRun, result.Status);
        Assert.Empty(kit.Identity.Calls);
    }
}
