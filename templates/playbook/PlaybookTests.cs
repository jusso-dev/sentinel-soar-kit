// STARTER TEMPLATE, not compiled. Copy to tests/Soar.Core.Tests/Playbooks/<Name>Tests.cs, then rename every Example*/example-* name.
// Guide: docs/extending.md. Asserts the plan and the quick-win switch.
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks;

public class ExamplePlaybookTests
{
    private readonly Kit _kit = new();

    [Fact]
    public void Plans_revoke_auto_and_password_change_on_approval()
    {
        var plan = _kit.Decisions.Plan(Fixtures.Incident("example"), PlaybookTypes.RespondExample);

        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.RevokeSessions && s.Mode == ActionMode.Auto);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.ForcePasswordChange && s.Mode == ActionMode.RequiresApproval);
    }

    [Fact]
    public void Switched_off_plans_nothing()
    {
        _kit.Config.QuickWins[QuickWins.Example] = false;
        Assert.Empty(_kit.Decisions.Plan(Fixtures.Incident("example"), PlaybookTypes.RespondExample).Steps);
    }
}
