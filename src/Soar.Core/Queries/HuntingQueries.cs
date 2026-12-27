using System.Globalization;
using Soar.Core.Model;

namespace Soar.Core.Queries;

/// <summary>Advanced Hunting queries (Graph runHuntingQuery). Every value goes through <see cref="Kql.Let"/>.</summary>
public static class HuntingQueries
{
    /// <summary>
    /// Sign-in summary per user over the look-back (DESIGN.md 5.4). The table name is configurable because
    /// the Advanced Hunting table is being renamed (DESIGN.md 19).
    /// </summary>
    public static string SignIns(string table, IReadOnlyCollection<string> upns, TimeSpan lookback)
    {
        if (!Kql.IsIdentifier(table))
        {
            throw new ArgumentException($"'{table}' is not a valid table name.", nameof(table));
        }

        ArgumentNullException.ThrowIfNull(upns);

        return $"""
            {Kql.Let("upns", upns.Select(u => u.ToLowerInvariant()).ToArray())}
            {table}
            | where Timestamp > ago({Kql.Minutes(lookback)})
            | extend upn = tolower(AccountUpn)
            | where upn in (upns)
            | summarize SignIns = count(), Failures = countif(ErrorCode != 0),
                Countries = make_set(Country, 10), IpAddresses = make_set(IPAddress, 10),
                Applications = make_set(Application, 10), LastSignIn = max(Timestamp) by upn
            """;
    }

    /// <summary>
    /// Copies of the reported messages and near copies (DESIGN.md 7.1 step 3): the same NetworkMessageId,
    /// or the same sender and subject, or a shared URL domain or attachment hash, within the window.
    /// Anything already removed (EmailPostDeliveryEvents) is excluded.
    /// </summary>
    public static string EmailCopies(
        IReadOnlyCollection<string> networkMessageIds,
        IReadOnlyCollection<(string Sender, string Subject)> senderSubjects,
        IReadOnlyCollection<string> urlDomains,
        IReadOnlyCollection<string> fileHashes,
        TimeSpan window,
        int maxRows) =>
        $"""
        {Kql.Let("ids", (networkMessageIds ?? []).Select(i => i.ToLowerInvariant()).ToArray())}
        {Kql.Let("pairs", (senderSubjects ?? []).Select(p => (p.Sender ?? "").ToLowerInvariant() + "\n" + (p.Subject ?? "")).ToArray())}
        {Kql.Let("domains", (urlDomains ?? []).Select(d => d.ToLowerInvariant()).ToArray())}
        {Kql.Let("hashes", (fileHashes ?? []).Select(h => h.ToLowerInvariant()).ToArray())}
        let since = ago({Kql.Minutes(window)});
        let byUrl = EmailUrlInfo | where Timestamp > since | where tolower(UrlDomain) in (domains) | project _msgId = tolower(NetworkMessageId) | distinct _msgId;
        let byFile = EmailAttachmentInfo | where Timestamp > since | where tolower(SHA256) in (hashes) | project _msgId = tolower(NetworkMessageId) | distinct _msgId;
        let removed = EmailPostDeliveryEvents | where Timestamp > since
            | where ActionResult == "Success" and ActionType in ("Phish ZAP", "Malware ZAP", "Manual Remediation", "Moved to deleted items", "Soft delete", "Hard delete")
            | project _msgId = tolower(NetworkMessageId), _rcpt = tolower(RecipientEmailAddress)
            | distinct _msgId, _rcpt;
        EmailEvents
        | where Timestamp > since
        | extend _msgId = tolower(NetworkMessageId), _rcpt = tolower(RecipientEmailAddress), pair = strcat(tolower(SenderFromAddress), "\n", Subject)
        | where _msgId in (ids) or pair in (pairs)
            or _msgId in (byUrl) or _msgId in (byFile)
        | where DeliveryAction == "Delivered"
        | join kind=leftanti removed on _msgId, _rcpt
        | extend auth = parse_json(AuthenticationDetails)
        | project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes,
            LatestDeliveryLocation, Spf = tostring(auth.SPF), Dkim = tostring(auth.DKIM),
            Dmarc = tostring(auth.DMARC), CompAuth = tostring(auth.CompAuth),
            IsNearCopy = _msgId !in (ids), SameSenderAndSubject = pair in (pairs)
        | take {Math.Max(1, maxRows).ToString(CultureInfo.InvariantCulture)}
        """;

    /// <summary>URL domains and attachment hashes of the reported messages, used to find near copies.</summary>
    public static string MessageArtefacts(IReadOnlyCollection<string> networkMessageIds, TimeSpan window) =>
        $"""
        {Kql.Let("ids", networkMessageIds.Select(i => i.ToLowerInvariant()).ToArray())}
        let since = ago({Kql.Minutes(window)});
        union
            (EmailUrlInfo | where Timestamp > since | where tolower(NetworkMessageId) in (ids) | project Kind = "domain", Value = tolower(UrlDomain)),
            (EmailAttachmentInfo | where Timestamp > since | where tolower(NetworkMessageId) in (ids) | project Kind = "sha256", Value = tolower(SHA256))
        | where isnotempty(Value)
        | distinct Kind, Value
        | take 50
        """;

    /// <summary>Who clicked URLs from these messages since delivery (DESIGN.md 7.1 step 5).</summary>
    public static string UrlClicks(IReadOnlyCollection<string> networkMessageIds, TimeSpan window) =>
        $"""
        {Kql.Let("ids", networkMessageIds.Select(i => i.ToLowerInvariant()).ToArray())}
        UrlClickEvents
        | where Timestamp > ago({Kql.Minutes(window)})
        | where tolower(NetworkMessageId) in (ids)
        | project Timestamp, AccountUpn, Url, ActionType, ThreatTypes, NetworkMessageId
        | take 500
        """;
}

/// <summary>Log Analytics queries against the client's Sentinel workspace.</summary>
public static class SentinelQueries
{
    /// <summary>
    /// Other incidents in the look-back that share an account, host or indicator value with this one, or
    /// have the same alerts (DESIGN.md 5.4 related incidents, and 7.10 duplicates). Alerts are compared by rule
    /// name, or by display name when no rule raised them, as in <see cref="IncidentAlert.Kind"/>. Incidents Defender
    /// merged into another are left out: they're empty, and the other one is here. Let names avoid KQL keywords:
    /// <c>let title = ...</c> doesn't parse (found against a real workspace).
    /// </summary>
    public static string RelatedIncidents(string incidentName, IReadOnlyCollection<string> alertKinds, IReadOnlyCollection<string> entityValues, TimeSpan lookback) =>
        $"""
        {Kql.Let("self", incidentName)}
        {Kql.Let("selfKinds", alertKinds.Select(k => k.ToLowerInvariant()).Distinct().Take(50).ToArray())}
        {Kql.Let("entities", entityValues.Select(v => v.ToLowerInvariant()).Distinct().Take(50).ToArray())}
        let since = ago({Kql.Minutes(lookback)});
        let recent = materialize(SecurityAlert | where TimeGenerated > since
            | summarize arg_max(TimeGenerated, DisplayName, Entities, ExtendedProperties) by SystemAlertId
            | extend _alertId = tolower(SystemAlertId), alertKind = tolower(coalesce(tostring(parse_json(ExtendedProperties)["Analytic Rule Name"]), DisplayName)));
        let sharing = recent
            | mv-expand entity = parse_json(Entities)
            | extend v = tolower(coalesce(tostring(entity.AadUserId), tostring(entity.Upn), tostring(entity.MdatpDeviceId),
                tostring(entity.Address), tostring(entity.Url), tostring(entity.Value), tostring(entity.DomainName)))
            | where isnotempty(v) and v in (entities)
            | summarize shared = make_set(v, 20) by _alertId;
        let sameKind = recent | where alertKind in (selfKinds) | project _alertId, alertKind;
        SecurityIncident
        | where TimeGenerated > since
        | summarize arg_max(TimeGenerated, *) by IncidentName
        | where tolower(IncidentName) != tolower(tostring(self)) and not(tostring(Labels) has "{IncidentLabels.MergedAway}")
        | mv-expand AlertId = AlertIds to typeof(string)
        | extend _alertId = tolower(AlertId)
        | join kind=leftouter sharing on _alertId
        | join kind=leftouter sameKind on _alertId
        | summarize SharedEntities = make_set(shared, 20), AlertKinds = make_set(alertKind, 50), Title = any(Title), Severity = any(Severity), Status = any(Status),
            IncidentNumber = any(IncidentNumber), CreatedTime = any(CreatedTime), IncidentUrl = any(IncidentUrl) by IncidentName
        | extend SameAlerts = array_length(selfKinds) > 0 and array_length(set_difference(selfKinds, AlertKinds)) == 0
        | where array_length(SharedEntities) > 0 or SameAlerts
        | order by CreatedTime desc
        | take 20
        """;

    /// <summary>The entities on each of these alerts, as the JSON text Sentinel stores.</summary>
    public static string AlertEntities(IReadOnlyCollection<string> alertIds, TimeSpan lookback) =>
        $"""
        {Kql.Let("ids", alertIds.Select(i => i.ToLowerInvariant()).ToArray())}
        SecurityAlert
        | where TimeGenerated > ago({Kql.Minutes(lookback)})
        | where tolower(SystemAlertId) in (ids)
        | summarize arg_max(TimeGenerated, Entities) by SystemAlertId
        | project SystemAlertId, Entities
        """;

    /// <summary>Quoted action names. Our own constants, never incident text.</summary>
    private static readonly string NotAResponse = string.Join(", ", ActionNames.NotAResponse.Select(a => $"\"{a}\""));

    /// <summary>Audit rows for the weekly report (DESIGN.md 7.11). Columns as in DESIGN.md 9.5.</summary>
    public static string AuditSummary(TimeSpan window) =>
        $"""
        SoarAudit_CL
        | where TimeGenerated > ago({Kql.Minutes(window)})
        | where Action !in ({NotAResponse})
        | summarize Actions = countif(Result == "Succeeded"),
            Approved = countif(Result == "Succeeded" and isnotempty(ApprovedBy)),
            TimedOut = countif(ErrorCode == "timed-out"),
            Denied = countif(ErrorCode in ("denied", "not-approver", "self-approval")),
            Failures = countif(Result == "Failed"),
            SkippedProtected = countif(ErrorCode == "protected"),
            DryRun = countif(Result == "DryRun"),
            DryRunActions = make_set_if(Action, Result == "DryRun", 20)
        """;

    /// <summary>Incidents by severity, and mean minutes from creation to the kit's first successful action.</summary>
    public static string IncidentSummary(TimeSpan window) =>
        $"""
        let since = ago({Kql.Minutes(window)});
        // SoarAudit_CL.IncidentId is the incident ARM ID; its last segment is SecurityIncident.IncidentName.
        let firstAction = SoarAudit_CL | where TimeGenerated > since and Result == "Succeeded" and Action !in ({NotAResponse})
            | extend IncidentName = tolower(tostring(split(IncidentId, "/")[-1]))
            | summarize FirstAction = min(TimeGenerated) by IncidentName;
        SecurityIncident
        | where CreatedTime > since
        | summarize arg_max(TimeGenerated, *) by IncidentName
        | extend IncidentName = tolower(IncidentName)
        | join kind=leftouter firstAction on IncidentName
        | summarize Incidents = count(), High = countif(Severity == "High"), Medium = countif(Severity == "Medium"),
            Low = countif(Severity == "Low"), Informational = countif(Severity == "Informational"),
            MeanMinutesToContain = avgif(datetime_diff("minute", FirstAction, CreatedTime), isnotnull(FirstAction))
        """;
}
