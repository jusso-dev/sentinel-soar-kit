using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Soar.Clients.Http;
using Soar.Core.Abstractions;
using Soar.Core.Model;

namespace Soar.Clients.Sentinel;

/// <summary>
/// Sentinel incidents ARM API (DESIGN.md 5.6). A comment's ID comes from its text, so writing it again replaces it. Labels need a read-modify-write
/// of the incident with its ETag; a concurrent update (412) is retried a few times.
/// </summary>
public sealed class SentinelIncidentWriter(HttpClient http, string apiVersion) : JsonApiClient(http, "Sentinel"), IIncidentWriter
{
    private const int MaxLabelAttempts = 3;

    public async Task<IncidentState> GetStateAsync(string incidentArmId, CancellationToken ct)
    {
        var incident = await GetAsync($"{Path(incidentArmId)}?api-version={apiVersion}", ct).ConfigureAwait(false);
        var props = incident?["properties"] as JsonObject ?? throw new ApiException("Incident has no properties.");
        return new(Str(props, "status"), Str(props, "classification"), Str(props, "classificationComment"),
            [.. Items(props, "labels").Select(l => Str(l, "labelName")).OfType<string>()]);
    }

    public async Task AddCommentAsync(string incidentArmId, string message, CancellationToken ct)
    {
        // The same text on the same incident gets the same ID. Durable writes it again when the answer got lost, and each run's
        // comment names its correlation ID, so no two comments that differ in meaning are alike.
        var id = new Guid(SHA256.HashData(Encoding.UTF8.GetBytes($"{incidentArmId.ToUpperInvariant()}\n{message}")).AsSpan(0, 16));
        var path = $"{Path(incidentArmId)}/comments/{id}?api-version={apiVersion}";
        using var _ = await SendJsonAsync(HttpMethod.Put, path, new { properties = new { message } }, ct).ConfigureAwait(false);
    }

    public Task AddLabelsAsync(string incidentArmId, IReadOnlyCollection<string> labels, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(labels);
        return UpdateAsync(incidentArmId, props =>
        {
            var existing = Items(props, "labels").ToList();
            var names = new HashSet<string>(existing.Select(l => Str(l, "labelName")).OfType<string>(), StringComparer.OrdinalIgnoreCase);
            var toAdd = labels.Where(l => !string.IsNullOrWhiteSpace(l) && names.Add(l)).ToList();
            if (toAdd.Count == 0)
            {
                return false;
            }

            props["labels"] = new JsonArray([.. existing.Select(l => l?.DeepClone()), .. toAdd.Select(n => (JsonNode)new JsonObject
            {
                ["labelName"] = n,
                ["labelType"] = "User",
            })]);
            return true;
        }, ct);
    }

    /// <summary>Status Closed with a classification and comment. Reason is set to match the classification.</summary>
    public async Task<string?> CloseAsync(
        string incidentArmId, IncidentClassification classification, string comment, AssessedIncident assessed, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(comment);
        ArgumentNullException.ThrowIfNull(assessed);
        string? change = null;
        await UpdateAsync(incidentArmId, (props, live) =>
        {
            if (string.Equals(Str(props, "status"), "Closed", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Checked on every read, and the ETag covers the time from here to the PUT.
            change = ChangeSince(assessed, live);
            if (change is not null)
            {
                return false;
            }

            props["status"] = "Closed";
            props["classification"] = classification.ToString();
            props["classificationReason"] = classification == IncidentClassification.BenignPositive ? "SuspiciousButExpected" : "IncorrectAlertLogic";
            props["classificationComment"] = comment.Length <= 1000
                ? comment
                : comment[..(char.IsHighSurrogate(comment[999]) ? 999 : 1000)];
            return true;
        }, ct).ConfigureAwait(false);
        return change;
    }

    private static string? ChangeSince(AssessedIncident assessed, JsonObject live)
    {
        // Sentinel always says both. Without them nobody knows that nothing was added.
        if (!TryGetAlertCount(live, out var alerts))
        {
            return "Sentinel didn't say how many alerts it has now.";
        }

        if (alerts > assessed.Alerts)
        {
            return $"it has {alerts} alerts now, and had {assessed.Alerts} when this was decided.";
        }

        if (live["severity"] is not JsonValue sv || !sv.TryGetValue<string>(out var sevText)
            || int.TryParse(sevText, out _)
            || !Enum.TryParse<IncidentSeverity>(sevText, ignoreCase: true, out var severity)
            || !Enum.IsDefined(severity))
        {
            return "Sentinel didn't say how severe it is now.";
        }

        return severity > assessed.Severity ? $"its severity is {severity} now, and was {assessed.Severity} when this was decided." : null;
    }

    private static bool TryGetAlertCount(JsonObject live, out long alerts)
    {
        alerts = 0;
        if (live["additionalData"] is not JsonObject additional || additional["alertsCount"] is not JsonValue value)
        {
            return false;
        }

        return value.TryGetValue(out alerts)
            || (value.TryGetValue<int>(out var i) && (alerts = i) >= int.MinValue);
    }

    /// <summary>PUT with a caller-chosen ID, so a retry updates the task instead of adding a second one.</summary>
    public async Task AddTaskAsync(string incidentArmId, Guid taskId, string title, string description, CancellationToken ct)
    {
        var path = $"{Path(incidentArmId)}/tasks/{taskId}?api-version={apiVersion}";
        using var _ = await SendJsonAsync(HttpMethod.Put, path, new { properties = new { title, description, status = "New" } }, ct).ConfigureAwait(false);
    }

    public async Task<bool> AssignIfUnownedAsync(string incidentArmId, DirectoryUser owner, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(owner);
        var assigned = false;
        await UpdateAsync(incidentArmId, props =>
        {
            assigned = string.IsNullOrEmpty(Str(props["owner"], "objectId"));
            if (assigned)
            {
                props["owner"] = new JsonObject
                {
                    ["objectId"] = owner.Id,
                    ["userPrincipalName"] = owner.UserPrincipalName,
                    ["assignedTo"] = owner.DisplayName ?? owner.UserPrincipalName,
                };
            }

            return assigned;
        }, ct).ConfigureAwait(false);
        return assigned;
    }

    public Task SetSeverityAsync(string incidentArmId, IncidentSeverity severity, CancellationToken ct) =>
        UpdateAsync(incidentArmId, props =>
        {
            if (string.Equals(Str(props, "severity"), severity.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            props["severity"] = severity.ToString();
            return true;
        }, ct);

    /// <summary>
    /// GET the incident, apply <paramref name="change"/> to a copy of its writable properties, and PUT it back
    /// with the ETag. A concurrent update (412 or 409) is retried with a fresh read. <paramref name="change"/>
    /// returns false when there's nothing to do.
    /// </summary>
    private Task UpdateAsync(string incidentArmId, Func<JsonObject, bool> change, CancellationToken ct) =>
        UpdateAsync(incidentArmId, (writable, _) => change(writable), ct);

    /// <summary>As above, and <paramref name="change"/> also gets every property as it was read.</summary>
    private async Task UpdateAsync(string incidentArmId, Func<JsonObject, JsonObject, bool> change, CancellationToken ct)
    {
        var path = $"{Path(incidentArmId)}?api-version={apiVersion}";
        for (var attempt = 1; ; attempt++)
        {
            var incident = await GetAsync(path, ct).ConfigureAwait(false) as JsonObject ?? throw new ApiException("Incident not found.");
            var props = incident["properties"] as JsonObject ?? throw new ApiException("Incident has no properties.");
            var writable = new JsonObject();
            foreach (var name in WritableProperties)
            {
                if (props[name] is { } value)
                {
                    writable[name] = value.DeepClone();
                }
            }

            if (!change(writable, props))
            {
                return;
            }

            var body = new JsonObject { ["etag"] = incident["etag"]?.DeepClone(), ["properties"] = writable };
            RemoveNulls(writable);

            try
            {
                using var _ = await SendJsonAsync(HttpMethod.Put, path, body, ct).ConfigureAwait(false);
                return;
            }
            catch (ApiException ex) when (ex.StatusCode is HttpStatusCode.PreconditionFailed or HttpStatusCode.Conflict && attempt < MaxLabelAttempts)
            {
                // Someone else updated the incident between our GET and PUT. Read it again.
            }
        }
    }

    private static readonly string[] WritableProperties =
        ["title", "severity", "status", "description", "classification", "classificationReason", "classificationComment", "owner", "labels"];

    private static string Path(string incidentArmId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(incidentArmId);
        var trimmed = incidentArmId.TrimStart('/');
        if (trimmed.Length == 0
            || trimmed.IndexOfAny(['?', '#', '\\', '\r', '\n']) >= 0
            || trimmed.Split('/').Any(s => Uri.UnescapeDataString(s) is "." or ".."))
        {
            throw new ArgumentException("Invalid Sentinel incident ARM resource ID.", nameof(incidentArmId));
        }

        return trimmed;
    }

    private static void RemoveNulls(JsonObject obj)
    {
        foreach (var key in obj.Where(p => p.Value is null).Select(p => p.Key).ToList())
        {
            obj.Remove(key);
        }
    }
}
