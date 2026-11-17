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
        if (values.Count == 0)
        {
            return new HashSet<string>();
        }

        var list = JsonSerializer.Serialize(values.Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxValues).ToArray());
        var query = BuildQuery(list);
        var result = await logs.QueryWorkspaceAsync<string>(workspaceId, query, new QueryTimeRange(lookback), cancellationToken: ct).ConfigureAwait(false);

        var matched = new HashSet<string>(result.Value, StringComparer.OrdinalIgnoreCase);
        return new HashSet<string>(values.Where(matched.Contains), StringComparer.OrdinalIgnoreCase);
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
