using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Core.Enrichment;

/// <summary>One enrichment source (DESIGN.md 5.4). Sources run in order and may read what earlier ones found.</summary>
public interface IEnrichmentSource
{
    /// <summary>Short name shown in the comment, for example "users".</summary>
    string Name { get; }

    /// <summary>Lower runs first.</summary>
    int Order { get; }

    bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config);

    /// <summary>
    /// Whether the source has anything to look up on this incident with this client's licences. A JSON playbook that
    /// depends on the source runs it whenever this is true, whatever <see cref="AppliesTo"/> says about playbook
    /// names and quick wins.
    /// </summary>
    bool CanRun(IncidentContext incident, SoarOptions config) => AppliesTo(incident, "", config);

    Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct);
}

/// <summary>
/// Runs every applicable source. Fails soft: a source that throws adds a note and the playbook carries on
/// with what it has (DESIGN.md 7.2). Cancellation is not swallowed.
/// </summary>
public sealed class EnrichmentService(
    IEnumerable<IEnrichmentSource> sources,
    IOptionsMonitor<SoarOptions> options,
    TimeProvider time,
    ILogger<EnrichmentService> logger)
{
    /// <param name="needed">Source names a JSON playbook depends on, run in addition to the ones that apply anyway.</param>
    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, string playbook, CancellationToken ct, IReadOnlySet<string>? needed = null)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var config = options.CurrentValue;
        var current = incident with { Enrichment = (incident.Enrichment ?? new IncidentEnrichment()) with { EnrichedAt = time.GetUtcNow() } };

        foreach (var source in sources.OrderBy(s => s.Order))
        {
            if (!source.AppliesTo(current, playbook, config) && !(needed?.Contains(source.Name) == true && source.CanRun(current, config)))
            {
                continue;
            }

            try
            {
                current = await source.EnrichAsync(current, ct).ConfigureAwait(false);
                current = Update(current, e => e with { Sources = [.. e.Sources, source.Name] });
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Enrichment source {Source} failed for {Incident}", source.Name, incident.IncidentArmId);
                current = Update(current, e => e with { Notes = [.. e.Notes, $"Enrichment from {source.Name} unavailable ({ex.GetType().Name})."] });
            }
        }

        return current;
    }

    internal static IncidentContext Update(IncidentContext incident, Func<IncidentEnrichment, IncidentEnrichment> change) =>
        incident with { Enrichment = change(incident.Enrichment ?? new IncidentEnrichment()) };
}
