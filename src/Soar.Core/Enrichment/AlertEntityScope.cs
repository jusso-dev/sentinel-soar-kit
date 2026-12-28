using System.Text.Json;
using Microsoft.Extensions.Logging;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.Queries;

namespace Soar.Core.Enrichment;

/// <summary>
/// Narrows an incident to the entities on the alerts a run is about (DESIGN.md 5.7). The trigger payload lists
/// entities for the whole incident, without saying which alert each came from, and Defender can put unrelated alerts
/// on one incident. So this reads the alerts' own rows from <c>SecurityAlert</c>.
///
/// It only ever removes entities the payload gave us. If any of the alerts can't be read, or the payload didn't list
/// them or say which product raised them, it removes nothing and says so, and <see cref="Workflow.PlanRules"/> makes
/// every action on an entity ask first.
/// </summary>
public sealed class AlertEntityScope(ISentinelLogsClient logs, ILogger<AlertEntityScope> logger)
{
    /// <summary>The longest a scheduled rule can look back, so the oldest an alert on a new incident can be.</summary>
    private static readonly TimeSpan Lookback = TimeSpan.FromDays(14);

    /// <param name="unsure">The payload doesn't say which of its alerts the playbook is for, so it was given all of them.</param>
    public async Task<IncidentContext> NarrowAsync(IncidentContext incident, IReadOnlyList<string>? alertIds, bool unsure, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(incident);
        if (alertIds is not { Count: > 0 })
        {
            // Made by hand, with no alerts: the whole incident is all there is. But when Sentinel counts alerts and lists
            // none, nobody knows who they're about.
            return incident is { AlertCount: > 0 and var count, Alerts.Count: 0 }
                ? incident with { Focus = new([], count, EntitiesKnown: false, []) }
                : incident;
        }

        var wanted = alertIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var about = incident.Alerts.Where(a => wanted.Contains(a.Id)).ToList();
        if (!unsure && about.Count == incident.Alerts.Count && incident.AllAlertsListed)
        {
            return incident;
        }

        var names = about.Select(a => a.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var others = Math.Max(incident.Alerts.Count, incident.AlertCount ?? 0) - about.Count;
        var focus = new AlertFocus(names, others, EntitiesKnown: false, []) { Severity = about.Count > 0 && about.All(a => a.Severity is not null) ? about.Max(a => a.Severity) : null };
        if (unsure || await ReadAsync(incident, wanted, ct).ConfigureAwait(false) is not { } onAlerts)
        {
            return incident with { Focus = focus };
        }

        var apps = about.SelectMany(a => a.AppIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var narrowed = incident with
        {
            Accounts = [.. incident.Accounts.Where(a => onAlerts.Has(a.ObjectId) || onAlerts.Has(a.Upn))],
            Mailboxes = [.. incident.Mailboxes.Where(a => onAlerts.Has(a.ObjectId) || onAlerts.Has(a.Upn))],
            Hosts = [.. incident.Hosts.Where(h => onAlerts.Has(h.MachineId) || onAlerts.Has(h.HostName))],
            Indicators = [.. incident.Indicators.Where(i => onAlerts.Has(i.Value))],
            MailMessages = [.. incident.MailMessages.Where(m => onAlerts.Has(m.NetworkMessageId))],
            Applications = [.. incident.Applications.Where(a => onAlerts.Has(a.AppId) || apps.Contains(a.AppId))],
        };
        narrowed = MailboxOwners.AddTo(narrowed, about);
        var leftOut = Names(incident).Except(Names(narrowed), StringComparer.OrdinalIgnoreCase).ToList();
        return narrowed with { Focus = focus with { EntitiesKnown = true, LeftOut = leftOut } };
    }

    private async Task<EntityValues?> ReadAsync(IncidentContext incident, HashSet<string> alertIds, CancellationToken ct)
    {
        try
        {
            var rows = await logs.QueryAsync(SentinelQueries.AlertEntities(alertIds, Lookback), Lookback, ct).ConfigureAwait(false);
            var values = new EntityValues();
            var read = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in rows)
            {
                // The column is text in the workspace, but a client library that parses it gives an array.
                if (row.Str("SystemAlertId") is { } id
                    && alertIds.Contains(id)
                    && row.TryGetPropertyValue("Entities", out var entities)
                    && values.TryAdd(row.Str("Entities") ?? entities?.ToJsonString()))
                {
                    read.Add(id);
                }
            }

            if (alertIds.IsSubsetOf(read))
            {
                return values;
            }

            logger.LogWarning("{Missing} of {Count} alerts aren't in SecurityAlert yet for {Incident}", alertIds.Count(id => !read.Contains(id)), alertIds.Count, incident.IncidentArmId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Reading alert entities failed for {Incident}", incident.IncidentArmId);
        }

        return null;
    }

    private static IEnumerable<string> Names(IncidentContext i) =>
        i.Accounts.Select(a => a.Upn ?? a.TargetId)
            .Concat(i.Hosts.Select(h => h.HostName ?? h.MachineId).OfType<string>())
            .Concat(i.Indicators.Select(x => x.Value))
            .Concat(i.MailMessages.Select(m => $"email to {m.Recipient}"))
            .Concat(i.Applications.Select(a => a.Name ?? a.AppId));

    /// <summary>
    /// Every value in the alerts' entities, compared whole. Entities nest (a process has an account and a file, a file
    /// has hashes) and refer to each other, and which field an ID is in varies by product, so any field counts.
    /// </summary>
    private sealed class EntityValues
    {
        internal const int MaxValues = 10_000;
        private readonly HashSet<string> _values = new(StringComparer.OrdinalIgnoreCase);

        public bool Has(string? value) => value is not null && _values.Contains(Normal(value));

        /// <summary>False when the alert's entities can't be read or exceed the safe cap, which isn't the same as having none.</summary>
        public bool TryAdd(string? entitiesJson)
        {
            if (string.IsNullOrWhiteSpace(entitiesJson))
            {
                return true;
            }

            try
            {
                using var doc = JsonDocument.Parse(entitiesJson, new JsonDocumentOptions { MaxDepth = 64 });
                return Add(doc.RootElement);
            }
            catch (JsonException)
            {
                return false;
            }
        }

        private bool Add(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.String:
                    return AddValue(e.GetString()!);
                case JsonValueKind.Array:
                    foreach (var item in e.EnumerateArray())
                    {
                        if (!Add(item))
                        {
                            return false;
                        }
                    }

                    break;
                case JsonValueKind.Object:
                    foreach (var p in e.EnumerateObject())
                    {
                        if (!Add(p.Value))
                        {
                            return false;
                        }
                    }

                    // The payload parser joins these the same way.
                    if (!Join(e, "Name", "UPNSuffix", "@") || !Join(e, "HostName", "DnsDomain", "."))
                    {
                        return false;
                    }

                    break;
            }

            return true;
        }

        private bool Join(JsonElement e, string first, string second, string separator)
        {
            if (e.TryGetProperty(first, out var a) && a.ValueKind == JsonValueKind.String && e.TryGetProperty(second, out var b) && b.ValueKind == JsonValueKind.String)
            {
                return AddValue($"{a.GetString()}{separator}{b.GetString()}");
            }

            return true;
        }

        private bool AddValue(string value)
        {
            var normal = Normal(value);
            if (_values.Contains(normal))
            {
                return true;
            }

            if (_values.Count >= MaxValues)
            {
                return false;
            }

            _values.Add(normal);
            return true;
        }

        // The same URL is written with and without its last slash.
        private static string Normal(string value) => value.Trim().TrimEnd('/');
    }
}
