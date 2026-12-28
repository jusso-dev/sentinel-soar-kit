using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Templates;

public class ExampleSourceTests
{
    [Fact]
    public async Task The_enrichment_template_runs_only_for_its_playbook_and_adds_a_note()
    {
        var kit = new Kit();
        var source = new ExampleSource(kit.Profiles, kit.Options);
        var incident = Fixtures.Incident("identity-high");

        Assert.True(source.AppliesTo(incident, "respond-example", kit.Config));
        Assert.False(source.AppliesTo(incident, PlaybookTypes.RespondUser, kit.Config));
        Assert.Contains(((await source.EnrichAsync(incident, default)).Enrichment?.Notes)!, n => n.EndsWith(": found", StringComparison.Ordinal));
    }
}
