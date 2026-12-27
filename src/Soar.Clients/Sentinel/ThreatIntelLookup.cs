using System.Text.Json;
using Azure.Monitor.Query;
using Soar.Core.Abstractions;

namespace Soar.Clients.Sentinel;

/// <summary>
/// Matches values against active indicators in <c>ThreatIntelIndicators</c> (DESIGN.md 5.4). Values are
/// passed as one JSON string through <see cref="LogsQueryClient.CreateQuery"/>, which escapes it, so no
/// entity value is ever concatenated into KQL (DESIGN.md 9.6).
/// </summary>
public sealed class ThreatIntelLookup(LogsQueryClient logs, string workspaceId, TimeSpan lookback) : IThreatIntelLookup
{
    public const int MaxValues = 200;

    public async Task<IReadOnlySet<string>> FindMatchesAsync(IReadOnlyCollection<string> values, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(values);
        var cleaned = values.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxValues).ToArray();
        if (cleaned.Length == 0)
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        var list = JsonSerializer.Serialize(cleaned);
        var query = BuildQuery(list);
        var result = await logs.QueryWorkspaceAsync<string>(workspaceId, query, new QueryTimeRange(lookback), cancellationToken: ct).ConfigureAwait(false);

        var matched = new HashSet<string>(result.Value.Where(v => v is not null), StringComparer.OrdinalIgnoreCase);
        return new HashSet<string>(cleaned.Where(matched.Contains), StringComparer.OrdinalIgnoreCase);
    }

    internal static string BuildQuery(string jsonValues) => LogsQueryClient.CreateQuery($"""
        let values = parse_json({jsonValues});
        ThreatIntelIndicators
        | summarize arg_max(TimeGenerated, *) by Id
        | where IsActive == true and coalesce(Revoked, false) == false and coalesce(IsDeleted, false) == false
        | where isnull(ValidUntil) or ValidUntil > now()
        | where ObservableValue in~ (values)
        | distinct ObservableValue
        """);
}
