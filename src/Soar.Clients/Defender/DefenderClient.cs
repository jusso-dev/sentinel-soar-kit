using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;
using Soar.Core.Model;

namespace Soar.Clients.Defender;

/// <summary>Defender for Endpoint API (DESIGN.md 6.3, 6.4).</summary>
public sealed class DefenderClient(HttpClient http) : JsonApiClient(http, "Defender"), IDefenderClient
{
    public async Task<DefenderMachine?> GetMachineAsync(string machineId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"machines/{Segment(machineId)}", ct).ConfigureAwait(false);
        if (node is null)
        {
            return null;
        }

        if (node is not JsonObject)
        {
            throw new ApiException("Defender machine response is not a JSON object.");
        }

        return new DefenderMachine(
            Str(node, "id") ?? machineId,
            Str(node, "computerDnsName"),
            [.. Items(node, "machineTags").Select(Str).OfType<string>()],
            Str(node, "rbacGroupName"),
            Str(node, "healthStatus"),
            Str(node, "riskScore"),
            Str(node, "lastIpAddress"),
            Str(node, "osPlatform"),
            Str(node, "exposureLevel"))
        {
            IpAddresses = UpAddresses(node),
        };
    }

    // Lenient, unlike the rest: this only feeds a warning, and the protected device guard reads the machine too. An odd entry
    // here mustn't stop every device action.
    private static List<string> UpAddresses(JsonNode node) =>
        [.. (node["ipAddresses"] as JsonArray ?? []).OfType<JsonObject>()
            .Where(a => a["operationalStatus"] is not JsonValue status || string.Equals(status.ToString(), "Up", StringComparison.OrdinalIgnoreCase))
            .Select(a => a["ipAddress"] is JsonValue ip ? ip.ToString() : "").Where(ip => ip.Length > 0)];

    /// <summary>Pending or in-progress action of the same type, so we don't stack on AIR or attack disruption.</summary>
    public async Task<bool> HasPendingMachineActionAsync(string machineId, string actionType, CancellationToken ct)
    {
        // Filter on status server side: a device with a long action history could push the pending one out of a top-N page.
        var filter = $"machineId eq {ODataString(machineId)} and type eq {ODataString(actionType)} and (status eq 'Pending' or status eq 'InProgress')";
        var node = await GetAsync($"machineactions?$filter={Uri.EscapeDataString(filter)}&$top=20", ct).ConfigureAwait(false);
        return RequiredRows(node, "value").Any(a => Str(a, "status") is "Pending" or "InProgress");
    }

    public async Task<MachineActionResult?> FindMachineActionAsync(string machineId, string actionType, string mark, DateTimeOffset since, CancellationToken ct)
    {
        // Defender can't filter on the comment.
        var filter = string.Create(System.Globalization.CultureInfo.InvariantCulture,
            $"machineId eq {ODataString(machineId)} and type eq {ODataString(actionType)} and creationDateTimeUtc ge {since.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}");
        var node = await GetAsync($"machineactions?$filter={Uri.EscapeDataString(filter)}", ct).ConfigureAwait(false);
        return RequiredRows(node, "value").FirstOrDefault(a => Str(a, "requestorComment")?.Contains(mark, StringComparison.Ordinal) == true) is { } found
            ? new MachineActionResult(Id(found, "machine action"), Str(found, "status") ?? "Unknown")
            : null;
    }

    public async Task<MachineActionResult?> GetMachineActionAsync(string actionId, CancellationToken ct)
    {
        var node = await GetOrNullAsync($"machineactions/{Segment(actionId)}", ct).ConfigureAwait(false);
        return node is null ? null : new MachineActionResult(Id(node, "machine action"), Str(node, "status") ?? "Unknown");
    }

    public Task<MachineActionResult> IsolateAsync(string machineId, IsolationType type, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "isolate", new { Comment = comment, IsolationType = type.ToString() }, ct);

    public async Task<MachineActionResult> CancelMachineActionAsync(string actionId, string comment, CancellationToken ct)
    {
        var node = await SendForJsonAsync(HttpMethod.Post, $"machineactions/{Segment(actionId)}/cancel", new { Comment = comment }, ct).ConfigureAwait(false);
        return new MachineActionResult(Id(node, "cancel"), Str(node, "status") ?? "Unknown");
    }

    public Task<MachineActionResult> UnisolateAsync(string machineId, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "unisolate", new { Comment = comment }, ct);

    public Task<MachineActionResult> RunAntiVirusScanAsync(string machineId, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "runAntiVirusScan", new { Comment = comment, ScanType = "Quick" }, ct);

    public Task<MachineActionResult> CollectInvestigationPackageAsync(string machineId, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "collectInvestigationPackage", new { Comment = comment }, ct);

    public Task<MachineActionResult> RestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "restrictCodeExecution", new { Comment = comment }, ct);

    public Task<MachineActionResult> UnrestrictCodeExecutionAsync(string machineId, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "unrestrictCodeExecution", new { Comment = comment }, ct);

    public Task<MachineActionResult> StopAndQuarantineFileAsync(string machineId, string sha1, string comment, CancellationToken ct) =>
        MachineActionAsync(machineId, "StopAndQuarantineFile", new { Comment = comment, Sha1 = sha1 }, ct);

    public async Task<ExistingIndicator?> FindIndicatorAsync(IndicatorType type, string value, CancellationToken ct)
    {
        var filter = $"indicatorValue eq {ODataString(value)} and indicatorType eq {ODataString(type.ToString())}";
        var node = await GetAsync($"indicators?$filter={Uri.EscapeDataString(filter)}&$top=1", ct).ConfigureAwait(false);
        return RequiredRows(node, "value").FirstOrDefault() is { } found
            ? new ExistingIndicator(Id(found, "indicator"), Str(found, "action") ?? "unknown", Str(found, "title"), Str(found, "description"))
            : null;
    }

    public async Task<string> SubmitIndicatorAsync(IndicatorSubmission indicator, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(indicator);
        var body = new
        {
            indicatorValue = indicator.Value,
            indicatorType = indicator.Type.ToString(),
            action = indicator.Remediate ? "BlockAndRemediate" : "Block",
            title = indicator.Title,
            description = indicator.Description,
            expirationTime = indicator.ExpiresAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
            severity = "High",
            generateAlert = true,
        };

        var node = await SendForJsonAsync(HttpMethod.Post, "indicators", body, ct).ConfigureAwait(false);
        return Id(node, "indicator");
    }

    public async Task<bool> DeleteIndicatorAsync(string indicatorId, CancellationToken ct)
    {
        try
        {
            using var _ = await SendJsonAsync(HttpMethod.Delete, $"indicators/{Segment(indicatorId)}", null, ct).ConfigureAwait(false);
            return true;
        }
        catch (ApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    private async Task<MachineActionResult> MachineActionAsync(string machineId, string verb, object body, CancellationToken ct)
    {
        var node = await SendForJsonAsync(HttpMethod.Post, $"machines/{Segment(machineId)}/{verb}", body, ct).ConfigureAwait(false);
        return new MachineActionResult(Id(node, verb), Str(node, "status") ?? "Unknown");
    }

    private static string Id(JsonNode? node, string what) =>
        node is JsonObject obj && obj["id"] is JsonValue value && value.ToString() is { Length: > 0 } id && !string.IsNullOrWhiteSpace(id)
            ? id
            : throw new ApiException($"Defender {what} response has no id.");
}
