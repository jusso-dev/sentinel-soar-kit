using System.Globalization;
using System.Text.Json.Nodes;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Queries;
using Soar.Core.Validation;

namespace Soar.Core.Enrichment;

internal static class Enrich
{
    public static IncidentContext With(this IncidentContext incident, Func<IncidentEnrichment, IncidentEnrichment> change) =>
        EnrichmentService.Update(incident, change);

    public static bool EnrichmentCommentOn(this SoarOptions o) => o.IsQuickWinEnabled(QuickWins.EnrichmentComment);

    /// <summary>A column as text. Numbers and booleans (KQL long, real, bool) come back as their JSON text.</summary>
    public static string? Str(this JsonObject row, string name)
    {
        if (!row.TryGetPropertyValue(name, out var v) || v is not JsonValue value)
        {
            return null;
        }

        return value.TryGetValue<string>(out var s) ? s
            : value.GetValueKind() is System.Text.Json.JsonValueKind.Number or System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False
                ? value.ToJsonString()
                : null;
    }

    public static int Int(this JsonObject row, string name) =>
        int.TryParse(row.Str(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : 0;

    /// <summary>
    /// A datetime column. The Log Analytics client stores KQL datetimes as DateTimeOffset values, not strings
    /// (found against a real workspace: related incidents showed 0001-01-01), so both forms are read.
    /// </summary>
    public static DateTimeOffset? Date(this JsonObject row, string name)
    {
        if (row.TryGetPropertyValue(name, out var v) && v is JsonValue value && value.TryGetValue<DateTimeOffset>(out var direct))
        {
            return direct;
        }

        return DateTimeOffset.TryParse(row.Str(name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;
    }

    /// <summary>A KQL dynamic array column, which may arrive as a JSON array or as a JSON string.</summary>
    public static List<string> Strings(this JsonObject row, string name, int max = 20)
    {
        if (!row.TryGetPropertyValue(name, out var node) || node is null)
        {
            return [];
        }

        if (node is JsonValue v && v.TryGetValue<string>(out var text))
        {
            try
            {
                node = JsonNode.Parse(text, documentOptions: new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
            }
            catch (System.Text.Json.JsonException)
            {
                return string.IsNullOrWhiteSpace(text) ? [] : [text];
            }
        }

        return node is JsonArray arr
            ? [.. arr.Select(x => x is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : x?.ToJsonString()).OfType<string>().Where(s => s.Length > 0).Take(max)]
            : [];
    }
}

/// <summary>Built-in role names for the comment. Unknown template IDs are shown as IDs.</summary>
internal static class RoleNames
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        [DefaultProtectedRoles.GlobalAdministrator] = "Global Administrator",
        [DefaultProtectedRoles.PrivilegedRoleAdministrator] = "Privileged Role Administrator",
        [DefaultProtectedRoles.PrivilegedAuthenticationAdministrator] = "Privileged Authentication Administrator",
        [DefaultProtectedRoles.SecurityAdministrator] = "Security Administrator",
        [DefaultProtectedRoles.ExchangeAdministrator] = "Exchange Administrator",
        [DefaultProtectedRoles.SharePointAdministrator] = "SharePoint Administrator",
        [DefaultProtectedRoles.UserAdministrator] = "User Administrator",
        [DefaultProtectedRoles.ApplicationAdministrator] = "Application Administrator",
        [DefaultProtectedRoles.CloudApplicationAdministrator] = "Cloud Application Administrator",
        [DefaultProtectedRoles.ConditionalAccessAdministrator] = "Conditional Access Administrator",
        [DefaultProtectedRoles.AuthenticationAdministrator] = "Authentication Administrator",
        [DefaultProtectedRoles.IntuneAdministrator] = "Intune Administrator",
        [DefaultProtectedRoles.DirectorySynchronizationAccounts] = "Directory Synchronization Accounts",
        [DefaultProtectedRoles.OnPremisesDirectorySyncAccount] = "On Premises Directory Sync Account",
    };

    public static string For(string id) => Names.GetValueOrDefault(id, id);
}

/// <summary>User details, roles and ID Protection risk (Graph User.Read.All, RoleManagement.Read.Directory, IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All).</summary>
public sealed class UserEnrichmentSource(IUserProfileClient profiles, IUserDirectory directory, Microsoft.Extensions.Options.IOptionsMonitor<SoarOptions> options, TimeProvider time) : IEnrichmentSource
{
    private const int MaxDetections = 10;
    private static readonly TimeSpan RiskLookback = TimeSpan.FromDays(30);

    public string Name => "users";
    public int Order => 10;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        CanRun(incident, config) && (config.EnrichmentCommentOn() || playbook == PlaybookTypes.RespondUser);

    public bool CanRun(IncidentContext incident, SoarOptions config) => incident.Accounts.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var config = options.CurrentValue;
        var users = new List<UserEnrichment>();
        var notes = new List<string>();
        var readDetections = config.Licences.EntraIdP2;
        foreach (var account in incident.Accounts.Take(Math.Max(1, config.Enrichment.MaxEntities)))
        {
            var profile = await profiles.GetProfileAsync(account.TargetId, ct).ConfigureAwait(false);
            if (profile is null)
            {
                notes.Add($"User {account.TargetId} not found in Entra ID.");
                continue;
            }

            var roles = await directory.GetDirectoryRoleTemplateIdsAsync(profile.Id, ct).ConfigureAwait(false);
            string? risk = null;
            if (config.Licences.EntraIdP2)
            {
                risk = await profiles.GetRiskLevelAsync(profile.Id, ct).ConfigureAwait(false);
            }

            IReadOnlyList<RiskDetection> detections = [];
            if (readDetections)
            {
                // Extra context with a permission of its own, so failing here mustn't lose the roles and risk level.
                try
                {
                    detections = await profiles.ListRiskDetectionsAsync(profile.Id, time.GetUtcNow() - RiskLookback, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    readDetections = false;
                    notes.Add($"Risk detections unavailable ({ex.GetType().Name}). Check that the responder has the Graph role IdentityRiskEvent.Read.All.");
                }
            }

            users.Add(new UserEnrichment(account.TargetId, profile.UserPrincipalName, profile.DisplayName, profile.Department,
                profile.JobTitle, profile.AccountEnabled, risk, [.. roles.Select(RoleNames.For).Order(StringComparer.Ordinal)])
            {
                RiskDetections = [.. detections.Take(MaxDetections)],
                AllRiskDetectionTypes = [.. detections.Select(d => d.Type).Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.OrdinalIgnoreCase)],
            });
        }

        if (incident.Accounts.Count > Math.Max(1, config.Enrichment.MaxEntities))
        {
            notes.Add($"Only the first {Math.Max(1, config.Enrichment.MaxEntities)} of {incident.Accounts.Count} accounts had their roles and risk looked up.");
        }

        if (!config.Licences.EntraIdP2)
        {
            notes.Add("User risk not checked: needs Entra ID P2.");
        }

        return incident.With(e => e with { Users = users, Notes = [.. e.Notes, .. notes] });
    }
}

/// <summary>Recent sign-ins from Advanced Hunting (Graph ThreatHunting.Read.All).</summary>
public sealed class SignInEnrichmentSource(IHuntingClient hunting, Microsoft.Extensions.Options.IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    public string Name => "sign-ins";
    public int Order => 20;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        config.EnrichmentCommentOn() && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) => Upns(incident, config.Enrichment.MaxEntities).Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var config = options.CurrentValue.Enrichment;
        var all = Upns(incident, int.MaxValue);
        var upns = all.Take(Math.Max(1, config.MaxEntities)).ToList();
        var query = HuntingQueries.SignIns(config.SignInTable, upns, config.SignInLookback);
        var rows = await hunting.QueryAsync(query, config.SignInLookback, ct).ConfigureAwait(false);
        var summaries = rows.Select(r =>
            {
                var apps = r.Strings("Applications");
                return new SignInSummary(
                    r.Str("upn") ?? "", r.Int("SignIns"), r.Int("Failures"),
                    r.Strings("Countries"), r.Strings("IpAddresses"), apps, r.Date("LastSignIn"))
                {
                    ApplicationsTruncated = r.Int("ApplicationCount") > apps.Count,
                };
            })
            .Where(s => EntityValidator.IsUpn(s.UserPrincipalName))
            .ToList();
        return incident.With(e => e with
        {
            SignIns = summaries,
            SignInsFor = upns,
            Notes = all.Count > upns.Count ? [.. e.Notes, $"Only the first {upns.Count} of {all.Count} accounts had their sign-ins looked up."] : e.Notes,
        });
    }

    private static List<string> Upns(IncidentContext incident, int max) =>
        [.. incident.Accounts.Select(a => a.Upn)
            .Concat(incident.Enrichment?.Users.Select(u => u.UserPrincipalName) ?? [])
            .OfType<string>().Where(EntityValidator.IsUpn).Distinct(StringComparer.OrdinalIgnoreCase).Take(Math.Max(1, max))];
}

/// <summary>Device details from Defender for Endpoint (Machine.Read.All).</summary>
public sealed class DeviceEnrichmentSource(IDefenderClient defender, Microsoft.Extensions.Options.IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    public string Name => "devices";
    public int Order => 30;

    // The VPN warning on an isolation card needs the device's addresses, with or without the enrichment comment.
    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        (config.EnrichmentCommentOn() || (playbook == PlaybookTypes.RespondDevice && config.Enrichment.VpnRanges is { Count: > 0 })) && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) =>
        config.Licences.DefenderForEndpointPlan >= 1 && incident.Hosts.Any(h => h.MachineId is not null);

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var devices = new List<DeviceEnrichment>();
        var max = Math.Max(1, options.CurrentValue.Enrichment.MaxEntities);
        var vpnRanges = options.CurrentValue.Enrichment.VpnRanges;
        var known = incident.Hosts.Where(h => h.MachineId is not null).ToList();
        foreach (var host in known.Take(max))
        {
            var m = await defender.GetMachineAsync(host.MachineId!, ct).ConfigureAwait(false);
            if (m is not null)
            {
                var validIps = m.IpAddresses.Append(m.LastIpAddress).Where(EntityValidator.IsIpAddress).ToList();
                var vpnAddress = validIps.FirstOrDefault(ip => OnVpn(ip, vpnRanges));
                bool? onVpn = vpnAddress is not null ? true : vpnRanges is { Count: > 0 } && validIps.Count > 0 ? false : null;
                devices.Add(new DeviceEnrichment(m.Id, m.ComputerDnsName, m.OsPlatform, m.RiskScore, m.ExposureLevel, m.HealthStatus, m.RbacGroupName, m.MachineTags)
                {
                    VpnAddress = vpnAddress,
                    OnVpn = onVpn,
                });
            }
        }

        return incident.With(e => e with
        {
            Devices = devices,
            Notes = known.Count > max ? [.. e.Notes, $"Only the first {max} of {known.Count} devices were looked up, so a VPN warning may be missing for the rest."] : e.Notes,
        });
    }

    private static bool OnVpn(string? address, List<string>? ranges) =>
        EntityValidator.IsIpAddress(address) && System.Net.IPAddress.TryParse(address, out var ip)
        && (ranges ?? []).Any(r => IpRange.TryParse(r, out var range) && range!.Contains(ip));
}

/// <summary>
/// How far each file on the incident has spread (Advanced Hunting, needs Defender for Endpoint Plan 2). Whoever is asked to
/// isolate one laptop should know when the same file is on ten.
/// </summary>
public sealed class FileEnrichmentSource(IHuntingClient hunting) : IEnrichmentSource
{
    private static readonly TimeSpan Window = TimeSpan.FromDays(30);
    private const int MaxFiles = 20;

    public string Name => "files";
    public int Order => 35;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        config.EnrichmentCommentOn() && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) =>
        config.Licences.DefenderForEndpointPlan >= 2 && Hashes(incident).Any();

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var all = Hashes(incident).ToList();
        var hashes = all.Take(MaxFiles).ToList();
        var rows = await hunting.QueryAsync(HuntingQueries.FilePrevalence(hashes, Window), Window, ct).ConfigureAwait(false);
        var seen = rows.Where(r => r.Str("Hash") is not null).ToLookup(r => r.Str("Hash")!, StringComparer.OrdinalIgnoreCase);
        var files = hashes.Select(h => seen[h].FirstOrDefault() is { } r
            ? new FileEnrichment(h, r.Int("Devices"), r.Strings("DeviceNames"), r.Date("FirstSeen"))
            : new FileEnrichment(h, 0, [], null)).ToList();
        return incident.With(e => e with
        {
            Files = files,
            Notes = all.Count > MaxFiles ? [.. e.Notes, $"Only the first {MaxFiles} of {all.Count} files were looked up on other devices."] : e.Notes,
        });
    }

    private static IEnumerable<string> Hashes(IncidentContext incident) => incident.Indicators
        .Where(i => i.Type is IndicatorType.FileSha256 or IndicatorType.FileSha1 or IndicatorType.FileMd5)
        .Select(i => i.Value.ToLowerInvariant()).Distinct(StringComparer.Ordinal);
}

/// <summary>
/// Marks indicators that match <c>ThreatIntelIndicators</c>, and checks phishing sender addresses and
/// domains too. Runs for every playbook: the decisions depend on it.
/// </summary>
public sealed class ThreatIntelEnrichmentSource(IThreatIntelLookup threatIntel) : IEnrichmentSource
{
    public string Name => "threat intel";
    public int Order => 5;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        incident.Indicators.Count > 0 || incident.MailMessages.Any(m => m.Sender is not null);

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var senders = incident.MailMessages.Select(m => m.Sender?.Trim()).Where(s => !string.IsNullOrEmpty(s))
            .SelectMany(s =>
            {
                var at = s!.LastIndexOf('@');
                if (at > 0 && at + 1 < s.Length)
                {
                    var domain = s[(at + 1)..].TrimEnd('.');
                    return domain.Length > 0 ? new[] { s, domain } : [s];
                }

                return [s];
            })
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var values = incident.Indicators.Select(i => i.Value).Concat(senders).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (values.Count == 0)
        {
            return incident;
        }

        var matches = await threatIntel.FindMatchesAsync(values, ct).ConfigureAwait(false);

        return incident.With(e => e with { ThreatIntelMatches = [.. senders.Where(matches.Contains)] }) with
        {
            Indicators = [.. incident.Indicators.Select(i => i with { ThreatIntelMatch = matches.Contains(i.Value) })],
        };
    }
}

/// <summary>Other incidents in the last 7 days sharing an entity or the same alerts (Log Analytics Reader on the workspace).</summary>
public sealed class RelatedIncidentSource(ISentinelLogsClient logs, Microsoft.Extensions.Options.IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    public string Name => "related incidents";
    public int Order => 40;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.Notify && (config.EnrichmentCommentOn() || config.IsQuickWinEnabled(QuickWins.NoiseReduction));

    public bool CanRun(IncidentContext incident, SoarOptions config) => true;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var lookback = options.CurrentValue.Enrichment.RelatedIncidentLookback;
        var trimmedId = incident.IncidentArmId.TrimEnd('/');
        var name = trimmedId[(trimmedId.LastIndexOf('/') + 1)..];
        var values = incident.Accounts.SelectMany(a => new[] { a.ObjectId, a.Upn })
            .Concat(incident.Hosts.Select(h => h.MachineId))
            .Concat(incident.Indicators.Select(i => i.Value))
            .OfType<string>().ToList();
        var rows = await logs.QueryAsync(SentinelQueries.RelatedIncidents(name, incident.AlertKinds, values, lookback), lookback, ct).ConfigureAwait(false);

        var related = rows.Select(r => new RelatedIncident(
                r.Str("IncidentName") ?? "",
                r.Int("IncidentNumber") is var n && n > 0 ? n : null,
                r.Str("Title") ?? "",
                r.Str("Severity"),
                r.Str("Status"),
                r.Date("CreatedTime") ?? DateTimeOffset.MinValue,
                r.Str("IncidentUrl"),
                string.Equals(r.Str("SameAlerts"), "true", StringComparison.OrdinalIgnoreCase),
                r.Strings("SharedEntities")))
            .Where(r => r.IncidentName.Length > 0)
            .ToList();
        return incident.With(e => e with { RelatedIncidents = related });
    }
}
