// STARTER TEMPLATE, not compiled. Copy to src/Soar.Core/Enrichment/<Name>Source.cs, then rename every Example*/example-* name.
// Guide: docs/extending.md.
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Core.Enrichment;

/// <summary>
/// One enrichment source. Sources run in Order before planning, and fail soft: an exception adds a note and never
/// blocks the playbook. Put what you find on IncidentEnrichment (add a property there if Notes isn't enough) so the
/// decision engine, the card and the comment can use it. Register in Soar.Core ServiceCollectionExtensions and in
/// tests/Soar.Testing/Kit.cs.
/// </summary>
public sealed class ExampleSource(IUserProfileClient profiles, IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    public string Name => "example";
    public int Order => 70;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.RespondExample && config.IsQuickWinEnabled(QuickWins.Example) && incident.Accounts.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var notes = new List<string>();
        foreach (var account in incident.Accounts.Take(options.CurrentValue.FanOut.MaxUsers))
        {
            var profile = await profiles.GetProfileAsync(account.TargetId, ct).ConfigureAwait(false);
            notes.Add($"{account.TargetId}: {(profile is null ? "not found" : "found")}");
        }

        return incident.With(e => e with { Notes = [.. e.Notes, .. notes] });
    }
}
