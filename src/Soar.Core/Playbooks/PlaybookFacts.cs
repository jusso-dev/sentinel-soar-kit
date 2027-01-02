using System.Globalization;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Core.Playbooks;

/// <summary>What sort of value a fact holds, which decides the comparisons it allows.</summary>
public enum FactKind
{
    Text,
    Number,
    YesNo,
    List,

    /// <summary>One of an ordered set of names, for example a risk level. <c>atLeast</c> works on it.</summary>
    Level,
}

/// <summary>What a fact is about. A step's facts are read for the thing the step acts on.</summary>
public enum FactScope
{
    Incident,
    User,
    Device,
    Indicator,
    Email,
}

/// <summary>A fact's value. Not known is different from empty: a condition on an unknown fact is never true.</summary>
public sealed record FactValue(bool Known, IReadOnlyList<string> Items)
{
    public static FactValue Unknown { get; } = new(false, []);

    public static FactValue Text(string? value) => new(true, string.IsNullOrEmpty(value) ? [] : [value]);
    public static FactValue TextOrUnknown(string? value) => string.IsNullOrWhiteSpace(value) ? Unknown : new(true, [value]);
    public static FactValue Number(int value) => new(true, [value.ToString(CultureInfo.InvariantCulture)]);
    public static FactValue YesNo(bool value) => new(true, [value ? "true" : "false"]);
    public static FactValue List(IEnumerable<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        return new(true, [.. values.Where(v => v is not null)]);
    }

    public string Display => !Known ? "unknown" : Items.Count == 0 ? "none" : string.Join(", ", Items);
}

/// <summary>Everything a fact can be read from: the enriched incident and the one thing being looked at.</summary>
public sealed record FactContext(IncidentContext Incident, SoarOptions Config)
{
    public AccountEntity? Account { get; init; }
    public HostEntity? Host { get; init; }
    public IndicatorEntity? Indicator { get; init; }
    public MailMessageEntity? Mail { get; init; }

    /// <summary>Values a playbook's test supplies in place of real enrichment. Null outside tests.</summary>
    public IReadOnlyDictionary<string, FactValue>? Given { get; init; }

    public bool Has(FactScope scope) => scope switch
    {
        FactScope.Incident => true,
        FactScope.User => Account is not null,
        FactScope.Device => Host is not null,
        FactScope.Indicator => Indicator is not null,
        FactScope.Email => Mail is not null,
        _ => false,
    };

    /// <summary>One context per thing of this kind on the incident.</summary>
    public IEnumerable<FactContext> Each(FactScope scope) => scope switch
    {
        FactScope.User => Incident.Accounts.Select(a => this with { Account = a }),
        FactScope.Device => Incident.Hosts.Select(h => this with { Host = h }),
        FactScope.Indicator => Incident.Indicators.Select(i => this with { Indicator = i }),
        FactScope.Email => Incident.MailMessages.Select(m => this with { Mail = m }),
        _ => [this],
    };

    internal IncidentEnrichment? Enrichment => Incident.Enrichment;
    internal bool Ran(string source) => Incident.Enrichment?.Sources.Contains(source) == true;

    internal UserEnrichment? User => Account is not { } a ? null : Enrichment?.Users.FirstOrDefault(u =>
        (!string.IsNullOrEmpty(u.TargetId) && string.Equals(u.TargetId, a.TargetId, StringComparison.OrdinalIgnoreCase))
        || (!string.IsNullOrEmpty(a.Upn) && string.Equals(u.UserPrincipalName, a.Upn, StringComparison.OrdinalIgnoreCase)));

    internal string? Upn => !string.IsNullOrWhiteSpace(Account?.Upn) ? Account.Upn
        : !string.IsNullOrWhiteSpace(User?.UserPrincipalName) ? User.UserPrincipalName
        : null;

    internal DeviceEnrichment? Device => Host is not { MachineId: { } id } || string.IsNullOrWhiteSpace(id) ? null
        : Enrichment?.Devices.FirstOrDefault(d => string.Equals(d.MachineId, id, StringComparison.OrdinalIgnoreCase));
}

/// <summary>One thing a condition or a message can refer to, for example <c>user.riskLevel</c>.</summary>
/// <param name="Source">The enrichment source that supplies it, or null when it's on the incident itself.</param>
public sealed record PlaybookFact(
    string Name,
    FactKind Kind,
    FactScope Scope,
    string? Source,
    string Description,
    string Example,
    IReadOnlyList<string> Levels,
    Func<FactContext, FactValue> Read)
{
    public const string LookupPrefix = "lookup.";
}

/// <summary>Names of the enrichment sources facts and actions depend on (<see cref="Enrichment.IEnrichmentSource.Name"/>).</summary>
public static class SourceNames
{
    public const string Users = "users";
    public const string SignIns = "sign-ins";
    public const string Devices = "devices";
    public const string Files = "files";
    public const string ThreatIntel = "threat intel";
    public const string Related = "related incidents";
    public const string Email = "email";
    public const string InboxRules = "inbox rules";
    public const string OAuthGrants = "oauth grants";
    public const string ProtectedIdentities = "protected identities";
}

/// <summary>Every fact a JSON playbook can use. The JSON schema, the builder page and the docs table come from this list.</summary>
public static class PlaybookFacts
{
    public static IReadOnlyList<string> RiskLevels { get; } = ["none", "low", "medium", "high"];
    public static IReadOnlyList<string> Severities { get; } = [.. Enum.GetNames<IncidentSeverity>()];
    private static readonly string[] DeviceRisk = ["None", "Informational", "Low", "Medium", "High"];
    private static readonly string[] Exposure = ["None", "Low", "Medium", "High"];

    public static IReadOnlyList<PlaybookFact> All { get; } =
    [
        Text("incident.title", FactScope.Incident, null, "The incident's title, for messages. Defender renames incidents, so use incident.alertNames in conditions.", "Impossible travel activity",
            c => FactValue.Text(c.Incident.Title)),
        List("incident.alertNames", FactScope.Incident, null, "Names of the alerts on the incident.", "Impossible travel activity",
            c => c.Incident.Alerts.Count > 0 ? FactValue.List(c.Incident.Alerts.Select(a => a.Name).Distinct(StringComparer.OrdinalIgnoreCase)) : FactValue.Unknown),
        Level("incident.severity", FactScope.Incident, null, "The incident's severity.", "High", Severities,
            c => FactValue.Text(c.Incident.Severity.ToString())),
        List("incident.products", FactScope.Incident, null, "Microsoft products that raised the alerts.", "Microsoft Entra ID Protection",
            c => FactValue.List(c.Incident.ProductNames)),
        List("incident.tags", FactScope.Incident, null, "Tags on the incident when it arrived.", "vip",
            c => FactValue.List(c.Incident.Labels)),
        List("incident.tactics", FactScope.Incident, null, "MITRE ATT&CK tactics on the incident.", "CredentialAccess",
            c => FactValue.List(c.Incident.Tactics)),
        Number("incident.number", FactScope.Incident, null, "The incident number shown in Sentinel.", "1042",
            c => c.Incident.IncidentNumber is { } n ? FactValue.Number(n) : FactValue.Unknown),
        Number("incident.accountCount", FactScope.Incident, null, "How many accounts are on the incident.", "3",
            c => FactValue.Number(c.Incident.Accounts.Count)),
        Number("incident.deviceCount", FactScope.Incident, null, "How many devices are on the incident.", "2",
            c => FactValue.Number(c.Incident.Hosts.Count)),
        Number("incident.indicatorCount", FactScope.Incident, null, "How many IPs, domains, URLs and file hashes are on the incident.", "4",
            c => c.Incident.AllIndicatorsRead ? FactValue.Number(c.Incident.Indicators.Count) : FactValue.Unknown),
        Number("incident.emailCount", FactScope.Incident, null, "How many reported emails are on the incident.", "2",
            c => FactValue.Number(c.Incident.MailMessages.Count)),
        Number("incident.emailCopyCount", FactScope.Incident, SourceNames.Email, "How many mailboxes received the reported email or its copies.", "10",
            c => c.Enrichment?.Email is { CopiesTruncated: false, UnreadCopies: 0 } e
                ? FactValue.Number(e.Copies.Where(x => !string.IsNullOrWhiteSpace(x.Recipient)).Select(x => x.Recipient).Distinct(StringComparer.OrdinalIgnoreCase).Count())
                : FactValue.Unknown),
        Number("incident.relatedCount", FactScope.Incident, SourceNames.Related, "Other recent incidents that share a user, device, indicator or the same alerts.", "4",
            c => c.Ran(SourceNames.Related) ? FactValue.Number(c.Enrichment!.RelatedIncidents.Count) : FactValue.Unknown),
        Number("incident.repeatCount", FactScope.Incident, SourceNames.Related, "Other recent incidents with the same alerts.", "3",
            c => c.Ran(SourceNames.Related) ? FactValue.Number(c.Enrichment!.RelatedIncidents.Count(r => r.SameAlerts)) : FactValue.Unknown),
        YesNo("incident.threatIntelMatch", FactScope.Incident, SourceNames.ThreatIntel, "Any indicator or email sender on the incident is in the client's threat intelligence.",
            c => c.Incident.Indicators.Any(i => i.ThreatIntelMatch) || (c.Enrichment?.ThreatIntelMatches.Count ?? 0) > 0 ? FactValue.YesNo(true)
                : !c.Incident.AllIndicatorsRead ? FactValue.Unknown
                : c.Ran(SourceNames.ThreatIntel) ? FactValue.YesNo(false)
                : c.Incident.Indicators.Count == 0 && !c.Incident.MailMessages.Any(m => m.Sender is not null) ? FactValue.YesNo(false)
                : FactValue.Unknown),
        YesNo("incident.involvesProtectedIdentity", FactScope.Incident, SourceNames.ProtectedIdentities, "Any account on the incident is protected (break-glass, admin or in the protected group).",
            c => c.Incident.Accounts.Count == 0 ? FactValue.YesNo(false)
                : c.Ran(SourceNames.ProtectedIdentities) ? FactValue.YesNo(c.Enrichment!.ProtectedAccounts.Count > 0)
                : FactValue.Unknown),
        Number("incident.usersWhoClickedCount", FactScope.Incident, SourceNames.Email, "How many people reached a link in the emails on this incident.", "2",
            // None that we can name isn't zero while a click doesn't say who it was.
            c => c.Enrichment?.Email is { ClicksChecked: true } e
                && e.Clicks.Where(x => x.Reached && !string.IsNullOrWhiteSpace(x.UserPrincipalName)).Select(x => x.UserPrincipalName).Distinct(StringComparer.OrdinalIgnoreCase).Count() is var people
                && (people > 0 || e.ClicksComplete)
                ? FactValue.Number(people)
                : FactValue.Unknown),
        Number("incident.usersWhoOpenedCount", FactScope.Incident, SourceNames.Email, "How many people opened, saved or ran an attachment that Defender or threat intelligence flagged. Needs Defender for Endpoint Plan 2.", "1",
            c => c.Enrichment?.Email is { OpensChecked: true } e
                && e.Opened.Select(o => o.UserPrincipalName).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Count() is var people
                && (people > 0 || e.Opened.Count == 0)
                ? FactValue.Number(people)
                : FactValue.Unknown),
        Number("incident.fileDeviceCount", FactScope.Incident, SourceNames.Files, "On how many devices the most widespread file on this incident has been in the last 30 days. Needs Defender for Endpoint Plan 2.", "5",
            // A file on a device of this incident is on one at least. None means that Defender has no events for it (yet).
            c => c.Ran(SourceNames.Files) && c.Enrichment!.Files.Select(f => f.Devices).DefaultIfEmpty(0).Max() is var devices
                && (devices > 0 || c.Incident.Hosts.Count == 0) ? FactValue.Number(devices) : FactValue.Unknown),
        YesNo("time.businessHours", FactScope.Incident, null, "It's inside the client's business hours (soar.config.json, businessHours).",
            c => FactValue.YesNo(c.Config.BusinessHours.IsWithin(c.Enrichment?.EnrichedAt ?? DateTimeOffset.UtcNow))),

        Text("user.name", FactScope.User, null, "The user's sign-in name.", "alice@contoso.com",
            c => FactValue.TextOrUnknown(FirstNonBlank(c.Upn, c.Account?.ObjectId))),
        Text("user.displayName", FactScope.User, SourceNames.Users, "The user's display name in Entra ID.", "Alice Smith",
            c => c.User is { } u ? FactValue.TextOrUnknown(u.DisplayName) : FactValue.Unknown),
        Level("user.riskLevel", FactScope.User, SourceNames.Users, "Entra ID Protection's risk level for the user. Needs Entra ID P2.", "high", RiskLevels,
            c => c.User?.RiskLevel is { } r && RiskLevels.Contains(r, StringComparer.OrdinalIgnoreCase) ? FactValue.Text(r.ToLowerInvariant()) : FactValue.Unknown),
        List("user.riskDetectionTypes", FactScope.User, SourceNames.Users, "Entra ID Protection risk detection types seen for the user in the last 30 days. Needs Entra ID P2.", "leakedCredentials",
            RiskDetectionTypes),
        Text("user.department", FactScope.User, SourceNames.Users, "The user's department in Entra ID.", "Finance",
            c => c.User is { } u ? FactValue.Text(u.Department) : FactValue.Unknown),
        Text("user.jobTitle", FactScope.User, SourceNames.Users, "The user's job title in Entra ID.", "Chief Financial Officer",
            c => c.User is { } u ? FactValue.Text(u.JobTitle) : FactValue.Unknown),
        YesNo("user.enabled", FactScope.User, SourceNames.Users, "The account is enabled.",
            c => c.User is { } u ? FactValue.YesNo(u.AccountEnabled) : FactValue.Unknown),
        YesNo("user.isAdmin", FactScope.User, SourceNames.Users, "The user holds any Entra directory role.",
            c => c.User is { } u ? FactValue.YesNo(u.DirectoryRoles.Count > 0) : FactValue.Unknown),
        List("user.roles", FactScope.User, SourceNames.Users, "Entra directory roles the user holds, active or eligible.", "Global Administrator",
            c => c.User is { } u ? FactValue.List(u.DirectoryRoles) : FactValue.Unknown),
        Number("signIns.count", FactScope.User, SourceNames.SignIns, "Sign-ins in the last 7 days.", "40",
            c => SignIn(c, s => FactValue.Number(s.SignIns), FactValue.Number(0))),
        Number("signIns.failures", FactScope.User, SourceNames.SignIns, "Failed sign-ins in the last 7 days.", "25",
            c => SignIn(c, s => FactValue.Number(s.Failures), FactValue.Number(0))),
        Number("signIns.countryCount", FactScope.User, SourceNames.SignIns, "How many countries the user signed in from in the last 7 days.", "3",
            c => SignIn(c, s => FactValue.Number(s.Countries.Count), FactValue.Number(0))),
        List("signIns.countries", FactScope.User, SourceNames.SignIns, "Countries the user signed in from in the last 7 days (two-letter codes).", "AU",
            c => SignIn(c, s => FactValue.List(s.Countries), FactValue.List([]))),
        List("signIns.apps", FactScope.User, SourceNames.SignIns, "Applications the user signed into in the last 7 days.", "Microsoft Teams",
            c => SignIn(c, s => s.ApplicationsTruncated ? FactValue.Unknown : FactValue.List(s.Applications), FactValue.List([]))),

        Text("device.name", FactScope.Device, null, "The device's name.", "ws-0042.corp.contoso.com",
            c => FactValue.TextOrUnknown(FirstNonBlank(c.Host?.HostName, c.Device?.ComputerDnsName, c.Host?.MachineId))),
        Level("device.riskScore", FactScope.Device, SourceNames.Devices, "Defender for Endpoint's risk score for the device.", "High", DeviceRisk,
            c => LevelOrUnknown(c.Device?.RiskScore, DeviceRisk)),
        Level("device.exposure", FactScope.Device, SourceNames.Devices, "Defender's exposure level for the device.", "Medium", Exposure,
            c => LevelOrUnknown(c.Device?.ExposureLevel, Exposure)),
        Text("device.os", FactScope.Device, SourceNames.Devices, "Operating system, as Defender names it.", "WindowsServer2022",
            c => FactValue.TextOrUnknown(c.Device?.OsPlatform)),
        Text("device.health", FactScope.Device, SourceNames.Devices, "Sensor health, for example Active or Inactive.", "Active",
            c => FactValue.TextOrUnknown(c.Device?.HealthStatus)),
        Text("device.group", FactScope.Device, SourceNames.Devices, "Defender device group.", "Servers",
            c => c.Device is { } d ? FactValue.Text(d.DeviceGroup) : FactValue.Unknown),
        List("device.tags", FactScope.Device, SourceNames.Devices, "Defender device tags.", "kiosk",
            c => c.Device is { } d ? FactValue.List(d.Tags) : FactValue.Unknown),
        YesNo("device.onVpn", FactScope.Device, SourceNames.Devices, "The device's address is inside the client's VPN ranges (soar.config.json, enrichment.vpnRanges).",
            c => c.Device is not { } d ? FactValue.Unknown
                : d.VpnAddress is not null || d.OnVpn == true ? FactValue.YesNo(true)
                : d.OnVpn == false ? FactValue.YesNo(false)
                : FactValue.Unknown),

        Level("indicator.type", FactScope.Indicator, null, "What the indicator is: ip, domain, url or file.", "file", [],
            c => c.Indicator is { } i ? FactValue.Text(IndicatorTypeName(i.Type)) : FactValue.Unknown),
        Text("indicator.value", FactScope.Indicator, null, "The IP address, domain, URL or file hash.", "203.0.113.50",
            c => c.Indicator is { } i ? FactValue.Text(i.Value) : FactValue.Unknown),
        YesNo("indicator.threatIntelMatch", FactScope.Indicator, SourceNames.ThreatIntel, "The indicator is in the client's threat intelligence.",
            c => c.Indicator is { } i && c.Ran(SourceNames.ThreatIntel) ? FactValue.YesNo(i.ThreatIntelMatch) : FactValue.Unknown),

        Text("email.sender", FactScope.Email, null, "The sender's address.", "billing@example.net",
            c => FactValue.TextOrUnknown(c.Mail?.Sender)),
        Text("email.senderDomain", FactScope.Email, null, "The part of the sender's address after the @.", "example.net",
            c => FactValue.TextOrUnknown(SenderDomain(c.Mail?.Sender))),
        Text("email.subject", FactScope.Email, null, "The email's subject.", "Overdue invoice",
            c => c.Mail is { } m ? FactValue.Text(m.Subject) : FactValue.Unknown),
        List("email.threats", FactScope.Email, SourceNames.Email, "Defender's verdicts on the email, for example Phish or Malware.", "Phish",
            c => Threats(c) is { } threats ? FactValue.List(threats) : FactValue.Unknown),
        YesNo("email.isMalicious", FactScope.Email, SourceNames.Email, "Defender says the email is phishing or malware.",
            c => Threats(c) is { } threats ? FactValue.YesNo(threats.Any(DecisionEngine.MaliciousThreats.Contains)) : FactValue.Unknown),
        YesNo("email.authPassed", FactScope.Email, SourceNames.Email, "At least one of SPF, DKIM, DMARC or composite authentication passed on the email, with no failures (and composite authentication passed when present).",
            EmailAuthPassed),
    ];

    private static readonly Dictionary<string, PlaybookFact> ByName = All.ToDictionary(f => f.Name, StringComparer.Ordinal);

    public static bool TryGet(string name, out PlaybookFact fact)
    {
        if (string.IsNullOrEmpty(name))
        {
            fact = default!;
            return false;
        }

        return ByName.TryGetValue(name, out fact!);
    }

    /// <summary><c>lookup.name.rows</c> is a number; <c>lookup.name.Column</c> is the first row's column as text.</summary>
    public static bool TryParseLookup(string name, out string lookup, out string field)
    {
        (lookup, field) = ("", "");
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        var parts = name.Split('.');
        if (parts.Length != 3 || parts[0] + "." != PlaybookFact.LookupPrefix || parts[1].Length == 0 || parts[2].Length == 0)
        {
            return false;
        }

        (lookup, field) = (parts[1], parts[2]);
        return true;
    }

    public const string RowsField = "rows";

    /// <summary>Reads a fact for whatever <paramref name="context"/> is looking at. Unknown when it can't be known.</summary>
    public static FactValue Read(string name, FactContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (string.IsNullOrEmpty(name))
        {
            return FactValue.Unknown;
        }

        if (context.Given is { } given && given.TryGetValue(name, out var supplied))
        {
            return supplied;
        }

        if (TryParseLookup(name, out var lookup, out var field))
        {
            var result = context.Enrichment?.Lookups.FirstOrDefault(l => l.Name == lookup);
            return result is null ? FactValue.Unknown
                : field == RowsField ? FactValue.Number(result.Rows)
                : result.First.TryGetValue(field, out var value) ? FactValue.Text(value)
                : FactValue.Unknown;
        }

        return TryGet(name, out var fact) ? fact.Read(context) : FactValue.Unknown;
    }

    public static string IndicatorTypeName(IndicatorType type) => type switch
    {
        IndicatorType.IpAddress => "ip",
        IndicatorType.DomainName => "domain",
        IndicatorType.Url => "url",
        _ => "file",
    };

    // No row for a user is an answer (no sign-ins), as long as the query ran and we knew who to ask about.
    private static FactValue SignIn(FactContext c, Func<SignInSummary, FactValue> read, FactValue none)
    {
        if (!c.Ran(SourceNames.SignIns) || string.IsNullOrWhiteSpace(c.Upn))
        {
            return FactValue.Unknown;
        }

        var upn = c.Upn;
        if (c.Enrichment!.SignInsFor is { } asked && !asked.Contains(upn, StringComparer.OrdinalIgnoreCase))
        {
            return FactValue.Unknown;
        }

        var summary = c.Enrichment!.SignIns.FirstOrDefault(s =>
            !string.IsNullOrWhiteSpace(s.UserPrincipalName)
            && string.Equals(s.UserPrincipalName, upn, StringComparison.OrdinalIgnoreCase));
        return summary is null ? none : read(summary);
    }

    private static FactValue RiskDetectionTypes(FactContext c)
    {
        if (c.User is not { } u)
        {
            return FactValue.Unknown;
        }

        var types = u.AllRiskDetectionTypes
            ?? [.. u.RiskDetections.Select(d => d.Type).Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.OrdinalIgnoreCase)];
        if (types.Count > 0)
        {
            return FactValue.List(types);
        }

        // Empty list only means "none" when P2 is licensed and the detection lookup didn't fail.
        var unavailable = c.Enrichment?.Notes.Any(n => n.StartsWith("Risk detections unavailable", StringComparison.Ordinal)) == true;
        return c.Config.Licences.EntraIdP2 && !unavailable ? FactValue.List([]) : FactValue.Unknown;
    }

    private static FactValue EmailAuthPassed(FactContext c)
    {
        if (c.Mail is not { } mail || c.Enrichment?.Email is not { } email)
        {
            return FactValue.Unknown;
        }

        var rows = email.Copies
            .Where(x => string.Equals(x.NetworkMessageId, mail.NetworkMessageId, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (rows.Count == 0)
        {
            return FactValue.Unknown;
        }

        var anyMissingAuth = false;
        foreach (var row in rows)
        {
            var a = row.Authentication;
            var hasAuth = !string.IsNullOrWhiteSpace(a.Spf)
                || !string.IsNullOrWhiteSpace(a.Dkim)
                || !string.IsNullOrWhiteSpace(a.Dmarc)
                || !string.IsNullOrWhiteSpace(a.CompAuth);
            if (!hasAuth)
            {
                anyMissingAuth = true;
                continue;
            }

            if (!a.Passed)
            {
                return FactValue.YesNo(false);
            }
        }

        return anyMissingAuth || email.CopiesTruncated || email.UnreadCopies > 0
            ? FactValue.Unknown
            : FactValue.YesNo(true);
    }

    /// <summary>
    /// Defender's verdicts on an email, from the alert and from its mail tables. When somebody reports a phish, the alert says
    /// nothing about it and the tables do. Null when neither does: an alert with no verdict isn't a verdict of "clean".
    /// </summary>
    private static List<string>? Threats(FactContext c)
    {
        if (c.Mail is not { } mail)
        {
            return null;
        }

        var rows = (c.Enrichment?.Email?.Copies ?? []).Where(x => string.Equals(x.NetworkMessageId, mail.NetworkMessageId, StringComparison.OrdinalIgnoreCase)).ToList();
        return mail.Threats.Count == 0 && rows.Count == 0 ? null
            : [.. mail.Threats.Concat(rows.SelectMany(x => x.Threats)).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static string? SenderDomain(string? sender)
    {
        if (string.IsNullOrWhiteSpace(sender))
        {
            return null;
        }

        var trimmed = sender.Trim();
        var at = trimmed.LastIndexOf('@');
        if (at <= 0 || at >= trimmed.Length - 1)
        {
            return null;
        }

        var local = trimmed[..at];
        var domain = trimmed[(at + 1)..];
        return string.IsNullOrWhiteSpace(local) || string.IsNullOrWhiteSpace(domain) ? null : domain;
    }

    private static string? FirstNonBlank(params string?[] values)
    {
        foreach (var value in values)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value;
            }
        }

        return null;
    }

    private static FactValue LevelOrUnknown(string? value, string[] levels) =>
        levels.FirstOrDefault(l => string.Equals(l, value, StringComparison.OrdinalIgnoreCase)) is { } match ? FactValue.Text(match) : FactValue.Unknown;

    private static PlaybookFact Text(string name, FactScope scope, string? source, string description, string example, Func<FactContext, FactValue> read) =>
        new(name, FactKind.Text, scope, source, description, example, [], read);

    private static PlaybookFact Number(string name, FactScope scope, string? source, string description, string example, Func<FactContext, FactValue> read) =>
        new(name, FactKind.Number, scope, source, description, example, [], read);

    private static PlaybookFact YesNo(string name, FactScope scope, string? source, string description, Func<FactContext, FactValue> read) =>
        new(name, FactKind.YesNo, scope, source, description, "true", [], read);

    private static PlaybookFact List(string name, FactScope scope, string? source, string description, string example, Func<FactContext, FactValue> read) =>
        new(name, FactKind.List, scope, source, description, example, [], read);

    private static PlaybookFact Level(string name, FactScope scope, string? source, string description, string example, IReadOnlyList<string> levels, Func<FactContext, FactValue> read) =>
        new(name, levels.Count > 0 ? FactKind.Level : FactKind.Text, scope, source, description, example, levels, read);
}
