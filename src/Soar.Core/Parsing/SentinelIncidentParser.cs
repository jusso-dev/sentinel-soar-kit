using System.Globalization;
using System.Text;
using System.Text.Json;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Parsing;

/// <summary>
/// Builds an <see cref="IncidentContext"/> from the Microsoft Sentinel incident trigger body that the thin
/// Logic App forwards unchanged (DESIGN.md 5.2). The payload is untrusted: every entity is validated and
/// anything that fails is dropped and recorded in <see cref="IncidentContext.RejectedEntities"/>.
/// </summary>
public static class SentinelIncidentParser
{
    private const int MaxEntities = 500;

    public static bool TryParse(string json, out IncidentContext? context, out string? error)
    {
        context = null;
        error = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "Body is empty.";
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(ReplaceBrokenEscapes(json), new JsonDocumentOptions { MaxDepth = 32 });
            return TryParse(doc.RootElement, out context, out error);
        }
        catch (JsonException ex)
        {
            error = $"Body is not valid JSON: {ex.Message}";
            return false;
        }
    }

    public static bool TryParse(JsonElement root, out IncidentContext? context, out string? error)
    {
        context = null;
        error = null;

        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("object", out var incident)
            || incident.ValueKind != JsonValueKind.Object)
        {
            error = "Body has no 'object' (expected the Sentinel incident trigger payload).";
            return false;
        }

        var armId = GetString(incident, "id");
        if (!IsIncidentArmId(armId))
        {
            error = "object.id is not a Sentinel incident ARM ID.";
            return false;
        }

        incident.TryGetProperty("properties", out var props);

        var accounts = new List<AccountEntity>();
        var hosts = new List<HostEntity>();
        var indicators = new List<IndicatorEntity>();
        var mails = new List<MailMessageEntity>();
        var apps = new List<ApplicationEntity>();
        var mailboxes = new List<AccountEntity>();
        var submissions = new List<MailMessageEntity>();
        var rejected = new List<string>();

        if (props.ValueKind == JsonValueKind.Object
            && props.TryGetProperty("relatedEntities", out var entities)
            && entities.ValueKind == JsonValueKind.Array)
        {
            var count = 0;
            foreach (var entity in entities.EnumerateArray())
            {
                if (count >= MaxEntities)
                {
                    rejected.Add($"RelatedEntities: truncated at {MaxEntities}");
                    break;
                }

                count++;
                ParseEntity(entity, accounts, hosts, indicators, mails, apps, mailboxes, submissions, rejected);
            }
        }

        var (alerts, alertsTruncated, rejectedAlerts) = ParseAlerts(props, rejected);
        var reportedAlertCount = GetInt(props, "additionalData", "alertsCount") is { } rawCount && rawCount >= 0 ? rawCount : (int?)null;
        var alertCount = alertsTruncated
            ? Math.Max(reportedAlertCount ?? 0, alerts.Count + 1)
            : rejectedAlerts > 0
                ? Math.Max(reportedAlertCount ?? 0, alerts.Count + rejectedAlerts)
                : reportedAlertCount;

        // The 7.9 analytics rule maps CloudApplication by name only (its AppId identifier is the numeric Defender
        // for Cloud Apps ID) and carries the Entra application ID in the custom detail "AppId". Use that when no
        // entity gave us one.
        if (apps.Count == 0)
        {
            var fromDetails = alerts.SelectMany(a => a.AppIds).Distinct(StringComparer.Ordinal).ToList();
            if (fromDetails.Count > 0)
            {
                apps.AddRange(fromDetails.Select(id => new ApplicationEntity(id, null)));
                rejected.RemoveAll(r => r.StartsWith("CloudApplication:", StringComparison.Ordinal));
            }
        }

        context = new IncidentContext
        {
            IncidentArmId = armId!,
            IncidentNumber = props.ValueKind == JsonValueKind.Object && props.TryGetProperty("incidentNumber", out var n)
                && n.ValueKind == JsonValueKind.Number && n.TryGetInt32(out var num) && num > 0 ? num : null,
            CreatedTime = DateTimeOffset.TryParse(GetString(props, "createdTimeUtc"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var created) ? created : null,
            Title = Truncate(GetString(props, "title"), 512) ?? "",
            Severity = ParseSeverity(GetString(props, "severity")),
            Status = GetString(props, "status"),
            ProductNames = GetStringArray(props, "additionalData", "alertProductNames"),
            Alerts = alerts,
            AlertCount = alertCount,
            Labels = GetLabels(props),
            Tactics = GetStringArray(props, "additionalData", "tactics"),
            Accounts = MergeAccounts(accounts),
            Mailboxes = MergeAccounts(mailboxes),
            Hosts = MergeHosts(hosts),
            Indicators = DistinctBy(indicators, i => $"{i.Type}|{i.Value.ToUpperInvariant()}"),
            MailMessages = DistinctBy([.. mails, .. submissions], m => $"{m.NetworkMessageId}|{m.Recipient}".ToUpperInvariant()),
            Applications = DistinctBy(apps, a => a.AppId.ToUpperInvariant()),
            IncidentUrl = SafeUrl(GetString(props, "additionalData", "providerIncidentUrl")) ?? SafeUrl(GetString(props, "incidentUrl")),
            RejectedEntities = rejected,
        };
        context = context.AllAlertsListed ? MailboxOwners.AddTo(context, context.Alerts) : context;
        return true;
    }

    /// <summary>
    /// <c>/subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}/providers/Microsoft.SecurityInsights/Incidents/{id}</c>
    /// </summary>
    public static bool IsIncidentArmId(string? value)
    {
        if (value is null || value.Length > 512)
        {
            return false;
        }

        var parts = value.Split('/');
        return parts.Length == 13
            && IsWorkspaceParts(parts)
            && parts[9].Equals("providers", StringComparison.OrdinalIgnoreCase)
            && parts[10].Equals("Microsoft.SecurityInsights", StringComparison.OrdinalIgnoreCase)
            && parts[11].Equals("Incidents", StringComparison.OrdinalIgnoreCase)
            && IsArmName(parts[12]);
    }

    /// <summary>
    /// <c>/subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}</c>
    /// </summary>
    public static bool IsWorkspaceResourceId(string? value)
    {
        if (value is null || value.Length > 400)
        {
            return false;
        }

        var parts = value.TrimEnd('/').Split('/');
        return parts.Length == 9 && IsWorkspaceParts(parts);
    }

    /// <summary>Whether <paramref name="incidentArmId"/> belongs to <paramref name="workspaceResourceId"/>. Fails closed on invalid IDs.</summary>
    public static bool IsInWorkspace(string? incidentArmId, string? workspaceResourceId)
    {
        if (!IsIncidentArmId(incidentArmId) || !IsWorkspaceResourceId(workspaceResourceId))
        {
            return false;
        }

        var prefix = workspaceResourceId!.TrimEnd('/') + "/providers/Microsoft.SecurityInsights/Incidents/";
        return incidentArmId!.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsWorkspaceParts(string[] parts) =>
        parts[0].Length == 0
        && parts[1].Equals("subscriptions", StringComparison.OrdinalIgnoreCase)
        && EntityValidator.IsGuid(parts[2])
        && parts[3].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)
        && IsArmName(parts[4])
        && parts[5].Equals("providers", StringComparison.OrdinalIgnoreCase)
        && parts[6].Equals("Microsoft.OperationalInsights", StringComparison.OrdinalIgnoreCase)
        && parts[7].Equals("workspaces", StringComparison.OrdinalIgnoreCase)
        && IsArmName(parts[8]);

    private static bool IsArmName(string part) =>
        part.Length is > 0 and <= 90
        && part is not "." and not ".."
        && !part.EndsWith('.')
        && part.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '(' or ')');

    private static void ParseEntity(
        JsonElement entity,
        List<AccountEntity> accounts,
        List<HostEntity> hosts,
        List<IndicatorEntity> indicators,
        List<MailMessageEntity> mails,
        List<ApplicationEntity> apps,
        List<AccountEntity> mailboxes,
        List<MailMessageEntity> submissions,
        List<string> rejected)
    {
        if (entity.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        var kind = GetString(entity, "kind");
        if (!entity.TryGetProperty("properties", out var p) || p.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        switch (kind)
        {
            case "Account":
                {
                    var objectId = GetString(p, "aadUserId");
                    var name = GetString(p, "accountName");
                    var suffix = GetString(p, "upnSuffix");
                    var upn = BuildUpn(name, suffix);
                    objectId = EntityValidator.IsGuid(objectId) ? objectId!.ToLowerInvariant() : null;
                    upn = EntityValidator.IsUpn(upn) ? upn : null;
                    if (objectId is null && upn is null)
                    {
                        rejected.Add("Account: no valid object ID or UPN");
                        return;
                    }

                    accounts.Add(new AccountEntity(upn, objectId));
                    return;
                }

            case "Mailbox":
                {
                    // Not its primary address: that needn't be the sign-in name, and could be somebody else's.
                    var objectId = GetString(p, "externalDirectoryObjectId");
                    var upn = GetString(p, "upn");
                    objectId = EntityValidator.IsGuid(objectId) && !Guid.Parse(objectId!).Equals(Guid.Empty) ? objectId!.ToLowerInvariant() : null;
                    upn = EntityValidator.IsUpn(upn) ? upn : null;
                    if (objectId is not null || upn is not null)
                    {
                        mailboxes.Add(new AccountEntity(upn, objectId));
                    }

                    return;
                }

            case "Host":
                {
                    var machineId = FirstValid(EntityValidator.IsMachineId,
                        GetString(p, "additionalData", "MdatpDeviceId"), GetString(p, "mdatpDeviceId"), GetString(p, "MdatpDeviceId"));
                    var hostName = CleanHostPart(GetString(p, "hostName"), trimLeadingDot: false);
                    var dns = CleanHostPart(GetString(p, "dnsDomain"), trimLeadingDot: true);
                    var fqdn = BuildHostFqdn(hostName, dns);
                    machineId = machineId?.ToLowerInvariant();
                    fqdn = fqdn is not null && (EntityValidator.IsDomain(fqdn) || IsNetBiosName(fqdn)) ? fqdn : null;
                    if (machineId is null && fqdn is null)
                    {
                        rejected.Add("Host: no valid Defender machine ID or host name");
                        return;
                    }

                    hosts.Add(new HostEntity(machineId, fqdn));
                    return;
                }

            case "Ip":
                AddIndicator(IndicatorType.IpAddress, GetString(p, "address"), indicators, rejected);
                return;

            case "DnsResolution":
                AddIndicator(IndicatorType.DomainName, GetString(p, "domainName"), indicators, rejected);
                return;

            case "Url":
                AddIndicator(IndicatorType.Url, GetString(p, "url"), indicators, rejected);
                return;

            case "FileHash":
                {
                    var type = GetString(p, "algorithm")?.ToUpperInvariant() switch
                    {
                        "SHA1" => IndicatorType.FileSha1,
                        "SHA256" => IndicatorType.FileSha256,
                        "MD5" => IndicatorType.FileMd5,
                        _ => (IndicatorType?)null,
                    };
                    if (type is null)
                    {
                        rejected.Add("FileHash: unsupported algorithm");
                        return;
                    }

                    AddIndicator(type.Value, GetString(p, "hashValue")?.ToLowerInvariant(), indicators, rejected);
                    return;
                }

            case "MailMessage":
                {
                    var id = GetString(p, "networkMessageId");
                    var recipient = GetString(p, "recipient");
                    if (!EntityValidator.IsNetworkMessageId(id) || !EntityValidator.IsEmailAddress(recipient))
                    {
                        rejected.Add("MailMessage: invalid network message ID or recipient");
                        return;
                    }

                    var sender = FirstValid(EntityValidator.IsEmailAddress,
                        GetString(p, "p2Sender"), GetString(p, "p1Sender"), GetString(p, "sender"));
                    mails.Add(new MailMessageEntity(
                        id!.ToLowerInvariant(),
                        recipient!,
                        sender,
                        Truncate(GetString(p, "subject"), 256),
                        GetStringArray(p, "threats"),
                        Truncate(GetString(p, "deliveryAction"), 128)));
                    return;
                }

            // What a user reported. The same mail is often there as a MailMessage too, which says more, so that one is kept.
            case "SubmissionMail":
                {
                    var id = GetString(p, "networkMessageId");
                    var recipient = GetString(p, "recipient");
                    if (EntityValidator.IsNetworkMessageId(id) && EntityValidator.IsEmailAddress(recipient))
                    {
                        submissions.Add(new MailMessageEntity(
                            id!.ToLowerInvariant(), recipient!, FirstValid(EntityValidator.IsEmailAddress, GetString(p, "sender")), Truncate(GetString(p, "subject"), 256), [], null));
                    }
                    else
                    {
                        rejected.Add("SubmissionMail: invalid network message ID or recipient");
                    }

                    return;
                }

            case "CloudApplication":
                {
                    // appId is the Entra application (client) ID. Defender for Cloud Apps uses a numeric appId
                    // for SaaS apps; only GUIDs identify an OAuth client we can act on.
                    var appId = FirstValid(EntityValidator.IsGuid,
                        GetString(p, "aadApplicationId"), GetString(p, "appId"), GetString(p, "applicationId"));
                    if (appId is null)
                    {
                        rejected.Add("CloudApplication: no Entra application ID");
                        return;
                    }

                    apps.Add(new ApplicationEntity(appId.ToLowerInvariant(), Truncate(FirstNonBlank(GetString(p, "name"), GetString(p, "friendlyName")), 256)));
                    return;
                }

            default:
                return;
        }
    }

    private static string? SafeUrl(string? value) => Cards.CardText.IsSafeLink(value) ? value : null;

    private static void AddIndicator(IndicatorType type, string? value, List<IndicatorEntity> indicators, List<string> rejected)
    {
        if (EntityValidator.IsValidIndicator(type, value))
        {
            indicators.Add(new IndicatorEntity(type, value!));
        }
        else
        {
            rejected.Add($"{type}: invalid value");
        }
    }

    /// <summary>
    /// The incident's alerts. The names of these fields come from a published trigger payload (Azure/logicapps issue
    /// 1093); <c>Analytic Rule Name</c> is only there for alerts from Sentinel's own rules.
    /// </summary>
    private static (List<IncidentAlert> Alerts, bool Truncated, int Rejected) ParseAlerts(JsonElement props, List<string> rejected)
    {
        if (props.ValueKind != JsonValueKind.Object
            || !props.TryGetProperty("alerts", out var items)
            || items.ValueKind != JsonValueKind.Array)
        {
            return ([], false, 0);
        }

        var alerts = new List<IncidentAlert>();
        var truncated = false;
        var rejectedCount = 0;
        var seen = 0;
        foreach (var item in items.EnumerateArray())
        {
            if (seen >= MaxEntities)
            {
                truncated = true;
                rejected.Add($"Alert: truncated at {MaxEntities}");
                break;
            }

            seen++;
            // Both the alert and its entity record are GUIDs; the ARM ID's last segment covers a payload without systemAlertId.
            var armId = GetString(item, "id")?.TrimEnd('/');
            var rawSystemId = GetString(item, "properties", "systemAlertId");
            var id = !string.IsNullOrWhiteSpace(rawSystemId) ? rawSystemId : armId?[(armId.LastIndexOf('/') + 1)..];
            var name = Truncate(GetString(item, "properties", "alertDisplayName") ?? GetString(item, "properties", "friendlyName"), 256);
            if (!IsAlertId(id) || string.IsNullOrWhiteSpace(name))
            {
                rejected.Add("Alert: no valid ID or name");
                rejectedCount++;
                continue;
            }

            alerts.Add(new IncidentAlert(
                id!.ToLowerInvariant(),
                name,
                Truncate(GetString(item, "properties", "additionalData", "Analytic Rule Name"), 256),
                Truncate(GetString(item, "properties", "productName"), 128))
            {
                Tactics = GetStringArray(item, "properties", "tactics"),
                Severity = TryParseSeverity(GetString(item, "properties", "severity")),
                AppIds = CustomDetailAppIds(GetString(item, "properties", "additionalData", "Custom Details")),
            });
        }

        return (DistinctBy(alerts, a => a.Id), truncated, rejectedCount);
    }

    /// <summary>
    /// Reads <c>AppId</c> from an alert's custom details, a JSON string such as <c>{"AppId":["guid"]}</c>. Only GUIDs
    /// are kept. To verify against a captured payload (DESIGN.md 19).
    /// </summary>
    internal static IReadOnlyList<string> CustomDetailAppIds(string? customDetails)
    {
        if (customDetails is null || customDetails.Length > 65_536)
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(ReplaceBrokenEscapes(customDetails), new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("AppId", out var value))
            {
                return [];
            }

            IEnumerable<JsonElement> values = value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().Take(MaxEntities) : [value];
            return [.. values
                .Where(v => v.ValueKind == JsonValueKind.String && EntityValidator.IsGuid(v.GetString()))
                .Select(v => v.GetString()!.ToLowerInvariant()).Distinct(StringComparer.Ordinal)];
        }
        catch (JsonException)
        {
            // Malformed custom details are ignored, not fatal.
            return [];
        }
    }

    /// <summary>
    /// Half of a surrogate pair, such as <c>\ud83d</c> on its own, is valid JSON, but reading it as text throws. Anyone who can
    /// send mail chooses a subject, and one broken character in it mustn't stop the response to the whole incident.
    /// </summary>
    private static string ReplaceBrokenEscapes(string json)
    {
        StringBuilder? repaired = null;
        for (var i = 0; i < json.Length - 1; i++)
        {
            if (json[i] != '\\')
            {
                continue;
            }

            var unit = CodeUnitAt(json, i);
            if (unit is { } c && char.IsSurrogate(c))
            {
                if (char.IsHighSurrogate(c) && CodeUnitAt(json, i + 6) is { } next && char.IsLowSurrogate(next))
                {
                    i += 11;
                    continue;
                }

                repaired ??= new StringBuilder(json);
                repaired[i + 2] = 'F';
                repaired[i + 3] = 'F';
                repaired[i + 4] = 'F';
                repaired[i + 5] = 'D';
            }

            // Past the escaped character, so the second backslash of an escaped one doesn't start another.
            i += unit is null ? 1 : 5;
        }

        return repaired?.ToString() ?? json;
    }

    /// <summary>The UTF-16 code unit of the <c>\uXXXX</c> escape at this position, or null when there isn't one.</summary>
    private static char? CodeUnitAt(string json, int at) =>
        at + 6 <= json.Length && json[at] == '\\' && json[at + 1] == 'u'
        && ushort.TryParse(json.AsSpan(at + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value)
            ? (char)value
            : null;

    private static bool IsAlertId(string? value) =>
        value is { Length: > 0 and <= 128 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static bool IsNetBiosName(string value) =>
        value.Length is > 0 and <= 15
        && char.IsAsciiLetterOrDigit(value[0])
        && char.IsAsciiLetterOrDigit(value[^1])
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');

    private static string? CleanHostPart(string? value, bool trimLeadingDot)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var cleaned = value.Trim();
        cleaned = trimLeadingDot ? cleaned.Trim('.') : cleaned.TrimEnd('.');
        return cleaned.Length == 0 ? null : cleaned;
    }

    private static string? BuildHostFqdn(string? hostName, string? dns)
    {
        if (hostName is null)
        {
            return null;
        }

        if (dns is null
            || hostName.Equals(dns, StringComparison.OrdinalIgnoreCase)
            || hostName.EndsWith("." + dns, StringComparison.OrdinalIgnoreCase))
        {
            return hostName;
        }

        return $"{hostName}.{dns}";
    }

    internal static List<AccountEntity> MergeAccounts(List<AccountEntity> accounts)
    {
        var merged = new List<AccountEntity>(accounts.Count);
        foreach (var account in accounts)
        {
            var matched = -1;
            for (var i = 0; i < merged.Count; i++)
            {
                if (SameAccount(merged[i], account))
                {
                    if (matched < 0)
                    {
                        merged[i] = new AccountEntity(merged[i].Upn ?? account.Upn, merged[i].ObjectId ?? account.ObjectId);
                        matched = i;
                    }
                    else if (SameAccount(merged[matched], merged[i]))
                    {
                        // A third entity carrying both ObjectId and UPN can bridge two earlier partial records,
                        // but a UPN-only entity must never collapse two distinct ObjectIds.
                        merged[matched] = new AccountEntity(merged[matched].Upn ?? merged[i].Upn, merged[matched].ObjectId ?? merged[i].ObjectId);
                        merged.RemoveAt(i);
                        i--;
                    }
                }
            }

            if (matched < 0)
            {
                merged.Add(account);
            }
        }

        return merged;
    }

    private static bool SameAccount(AccountEntity a, AccountEntity b) =>
        (a.ObjectId is not null && b.ObjectId is not null && string.Equals(a.ObjectId, b.ObjectId, StringComparison.OrdinalIgnoreCase))
        || (a.Upn is not null && b.Upn is not null && string.Equals(a.Upn, b.Upn, StringComparison.OrdinalIgnoreCase) && (a.ObjectId is null || b.ObjectId is null));

    private static List<HostEntity> MergeHosts(List<HostEntity> hosts)
    {
        var merged = new List<HostEntity>(hosts.Count);
        foreach (var host in hosts)
        {
            var matched = -1;
            for (var i = 0; i < merged.Count; i++)
            {
                if (SameHost(merged[i], host))
                {
                    if (matched < 0)
                    {
                        merged[i] = new HostEntity(merged[i].MachineId ?? host.MachineId, merged[i].HostName ?? host.HostName);
                        matched = i;
                    }
                    else if (SameHost(merged[matched], merged[i]))
                    {
                        merged[matched] = new HostEntity(merged[matched].MachineId ?? merged[i].MachineId, merged[matched].HostName ?? merged[i].HostName);
                        merged.RemoveAt(i);
                        i--;
                    }
                }
            }

            if (matched < 0)
            {
                merged.Add(host);
            }
        }

        return merged;
    }

    private static bool SameHost(HostEntity a, HostEntity b) =>
        (a.MachineId is not null && b.MachineId is not null && string.Equals(a.MachineId, b.MachineId, StringComparison.OrdinalIgnoreCase))
        || (a.HostName is not null && b.HostName is not null && string.Equals(a.HostName, b.HostName, StringComparison.OrdinalIgnoreCase) && (a.MachineId is null || b.MachineId is null));

    private static string? BuildUpn(string? name, string? suffix)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(suffix))
        {
            return name.Contains('@', StringComparison.Ordinal) ? name : null;
        }

        return name.EndsWith("@" + suffix, StringComparison.OrdinalIgnoreCase) ? name : $"{name}@{suffix}";
    }

    private static string? FirstValid(Func<string?, bool> isValid, params string?[] values)
    {
        foreach (var value in values)
        {
            if (isValid(value))
            {
                return value;
            }
        }

        return null;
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

    private static IncidentSeverity ParseSeverity(string? value) =>
        TryParseSeverity(value) ?? IncidentSeverity.Informational;

    private static IncidentSeverity? TryParseSeverity(string? value) =>
        !string.IsNullOrEmpty(value) && char.IsAsciiLetter(value[0])
        && Enum.TryParse<IncidentSeverity>(value, ignoreCase: true, out var s) && Enum.IsDefined(s)
            ? s
            : null;

    private static List<string> GetLabels(JsonElement props)
    {
        if (props.ValueKind != JsonValueKind.Object
            || !props.TryGetProperty("labels", out var labels)
            || labels.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        return [.. labels.EnumerateArray()
            .Take(MaxEntities)
            .Select(l => l.ValueKind == JsonValueKind.Object ? GetString(l, "labelName") : null)
            .OfType<string>()
            .Select(l => Truncate(l, 256)!)];
    }

    private static string? GetString(JsonElement element, params string[] path)
    {
        foreach (var name in path)
        {
            if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out element))
            {
                return null;
            }
        }

        return element.ValueKind == JsonValueKind.String ? element.GetString() : null;
    }

    private static int? GetInt(JsonElement element, params string[] path)
    {
        foreach (var name in path)
        {
            if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out element))
            {
                return null;
            }
        }

        return element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out var value) ? value : null;
    }

    private static List<string> GetStringArray(JsonElement element, params string[] path)
    {
        foreach (var name in path)
        {
            if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out element))
            {
                return [];
            }
        }

        return element.ValueKind == JsonValueKind.Array
            ? [.. element.EnumerateArray().Take(MaxEntities).Where(e => e.ValueKind == JsonValueKind.String).Select(e => Truncate(e.GetString(), 128)!)]
            : [];
    }

    private static string? Truncate(string? value, int max)
    {
        if (value is null || value.Length <= max)
        {
            return value;
        }

        if (max <= 0)
        {
            return "";
        }

        var cut = max;
        if (char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return value[..cut];
    }

    private static List<T> DistinctBy<T>(List<T> items, Func<T, string> key) => [.. items.DistinctBy(key, StringComparer.Ordinal)];
}
