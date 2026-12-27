using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Soar.Core.Abstractions;
using Soar.Core.Enrichment;
using Soar.Core.Model;

namespace Soar.Core.Playbooks;

/// <summary>
/// Runs a playbook's own KQL lookups, read-only, after the standard enrichment. Fails soft like every other source:
/// a lookup that fails leaves its facts unknown, so steps that depend on it skip or ask.
/// </summary>
public sealed class PlaybookLookupRunner(IHuntingClient hunting, ISentinelLogsClient sentinel, ILogger<PlaybookLookupRunner> logger)
{
    private const int SampleRows = 3;
    private const int MaxCell = 200;

    public async Task<IncidentContext> RunAsync(IncidentContext incident, IReadOnlyList<PlaybookLookup> lookups, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(lookups);
        foreach (var lookup in lookups)
        {
            try
            {
                IKqlClient client = lookup.Source == LookupSource.Defender ? hunting : sentinel;
                var rows = await client.QueryAsync(LookupQuery.Build(lookup.Query, incident), lookup.Lookback, ct).ConfigureAwait(false);
                var result = new LookupResult(lookup.Name, rows.Count, rows.Count > 0 ? Columns(rows[0]) : new Dictionary<string, string>(),
                    lookup.Show ? [.. rows.Take(SampleRows).Select(r => string.Join(", ", Columns(r).Select(c => $"{c.Key}={c.Value}")))] : []);
                incident = incident.With(e => e with { Lookups = [.. e.Lookups, result] });
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Lookup {Lookup} failed for {Incident}", lookup.Name, incident.IncidentArmId);
                incident = incident.With(e => e with { Notes = [.. e.Notes, $"Lookup {lookup.Name} failed ({ex.GetType().Name}), so its results aren't known."] });
            }
        }

        return incident;
    }

    private static Dictionary<string, string> Columns(JsonObject row)
    {
        var columns = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in row.Select(p => p.Key).Take(20))
        {
            var text = row.Date(name) is { } date && row[name] is JsonValue v && v.TryGetValue<DateTimeOffset>(out _)
                ? date.UtcDateTime.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)
                : row.Str(name) ?? (row[name] is { } node ? node.ToJsonString() : "");
            columns[name] = Truncate(text, MaxCell);
        }

        return columns;
    }

    private static string Truncate(string text, int max)
    {
        if (text.Length <= max)
        {
            return text;
        }

        var cut = max - 1;
        if (cut > 0 && char.IsHighSurrogate(text[cut - 1]))
        {
            cut--;
        }

        return string.Concat(text.AsSpan(0, cut), "…");
    }
}
