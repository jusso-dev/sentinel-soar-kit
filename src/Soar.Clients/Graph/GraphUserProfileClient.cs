using System.Globalization;
using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;
using Soar.Core.Model;

namespace Soar.Clients.Graph;

/// <summary>User details (User.Read.All) and ID Protection risk (IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All).</summary>
public sealed class GraphUserProfileClient(HttpClient http) : JsonApiClient(http, "Graph"), IUserProfileClient
{
    public async Task<UserProfile?> GetProfileAsync(string idOrUpn, CancellationToken ct)
    {
        var node = await GetOrNullAsync(
            $"users/{Segment(idOrUpn)}?$select=id,userPrincipalName,displayName,department,jobTitle,accountEnabled", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        var id = Str(node, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ApiException("Graph user has no id.");
        }

        return new UserProfile(
            id,
            Str(node, "userPrincipalName") ?? "",
            Str(node, "displayName"),
            Str(node, "department"),
            Str(node, "jobTitle"),
            Bool(node, "accountEnabled") ?? throw new ApiException("Graph user has no accountEnabled."));
    }

    public async Task<string?> GetRiskLevelAsync(string userId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"identityProtection/riskyUsers/{Segment(userId)}?$select=riskLevel,riskState", ct).ConfigureAwait(false);
        return node is null ? "none" : Str(node, "riskLevel");
    }

    public async Task<IReadOnlyList<RiskDetection>> ListRiskDetectionsAsync(string userId, DateTimeOffset since, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        var filter = string.Create(CultureInfo.InvariantCulture,
            $"userId eq {ODataString(userId)} and detectedDateTime ge {since.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}");
        string? next = $"identityProtection/riskDetections?$filter={Uri.EscapeDataString(filter)}"
            + "&$select=riskEventType,riskLevel,riskState,detectedDateTime,ipAddress,location&$top=500";
        var visited = new HashSet<string>(StringComparer.Ordinal) { next };
        var found = new List<RiskDetection>();
        for (var page = 0; next is not null; page++)
        {
            var node = await GetAsync(next, ct).ConfigureAwait(false);
            found.AddRange(RequiredItems(node, "value").Select(ToRiskDetection));
            next = NextPage(node, visited, page, maxPages: 5);
        }

        // The API can't sort.
        return [.. found.Where(d => d.State is not ("dismissed" or "confirmedSafe")).OrderByDescending(d => d.DetectedAt ?? DateTimeOffset.MinValue)];
    }

    private static RiskDetection ToRiskDetection(JsonNode? node)
    {
        var place = node?["location"] as JsonObject;
        var location = string.Join(", ", new[] { Str(place, "city"), Str(place, "countryOrRegion") }.Where(s => !string.IsNullOrWhiteSpace(s)));
        return new RiskDetection(
            Str(node, "riskEventType") ?? "unknown",
            Str(node, "riskLevel"),
            Str(node, "riskState"),
            DateTimeOffset.TryParse(Str(node, "detectedDateTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null,
            location.Length == 0 ? null : location,
            Str(node, "ipAddress"));
    }
}
