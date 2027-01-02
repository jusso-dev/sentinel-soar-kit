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
                Applications = make_set_if(Application, isnotempty(Application), 10),
                ApplicationCount = dcountif(Application, isnotempty(Application)),
                LastSignIn = max(Timestamp) by upn
            """;
    }

    /// <summary>
    /// How many devices each file has been on, and since when (DESIGN.md 5.4). One row per hash, by whichever kind of hash
    /// the incident has. Counted exactly: "one device" and "two devices" are different incidents.
    /// </summary>
    public static string FilePrevalence(IReadOnlyCollection<string> hashes, TimeSpan window) =>
        $"""
        {Kql.Let("hashes", hashes.Select(h => h.ToLowerInvariant()).ToArray())}
        DeviceFileEvents
        | where Timestamp > ago({Kql.Minutes(window)})
        | where SHA256 in~ (hashes) or SHA1 in~ (hashes) or MD5 in~ (hashes)
        // An alert often gives several hashes of one file. Each gets its own row, or the others would look unseen.
        | mv-expand Hash = pack_array(tolower(SHA256), tolower(SHA1), tolower(MD5)) to typeof(string)
        | where Hash in (hashes)
        | summarize FirstSeen = min(Timestamp), DeviceName = take_any(DeviceName) by Hash, DeviceId
        | summarize Devices = count(), DeviceNames = make_set(DeviceName, 10), FirstSeen = min(FirstSeen) by Hash
        """;

    /// <summary>
    /// Copies of the reported messages and near copies (DESIGN.md 7.1 step 3): the same NetworkMessageId,
    /// or the same sender and subject, or a shared URL domain or attachment hash, within the window.
    /// Anything already removed (EmailPostDeliveryEvents) is excluded, going by the last thing that happened to it: mail that
    /// was put back in the inbox, by an undo or by an administrator, is there again. Junk is in the mailbox too: people open it
    /// and click there.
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
            | where ActionResult =~ "Success" and ActionType in~ ("Phish ZAP", "Malware ZAP", "Manual remediation", "Moved to deleted items", "Soft delete", "Hard delete")
            | summarize arg_max(Timestamp, Action) by _msgId = tolower(NetworkMessageId), _rcpt = tolower(RecipientEmailAddress)
            | where not(Action has_any ("inbox", "junk"))
            | project _msgId, _rcpt;
        EmailEvents
        | where Timestamp > since
        | extend _msgId = tolower(NetworkMessageId), _rcpt = tolower(RecipientEmailAddress), pair = strcat(tolower(SenderFromAddress), "\n", Subject)
        | where _msgId in (ids) or pair in (pairs)
            or _msgId in (byUrl) or _msgId in (byFile)
        | where DeliveryAction in~ ("Delivered", "Junked")
        | join kind=leftanti removed on _msgId, _rcpt
        | extend auth = parse_json(AuthenticationDetails)
        | project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes,
            LatestDeliveryLocation, Spf = tostring(auth.SPF), Dkim = tostring(auth.DKIM),
            Dmarc = tostring(auth.DMARC), CompAuth = tostring(auth.CompAuth),
            IsNearCopy = _msgId !in (ids), SameSenderAndSubject = pair in (pairs)
        | order by IsNearCopy asc, SameSenderAndSubject desc, Timestamp desc
        | take {Math.Max(1, maxRows).ToString(CultureInfo.InvariantCulture)}
        """;

    /// <summary>
    /// Links, attachments and sender addresses read from the reported messages. The query returns one more when there are
    /// more, so the caller can tell: the sender decides how many links there are to hide a bad one among.
    /// </summary>
    public const int MaxArtefacts = 1000;

    /// <summary>
    /// Links, their domains, attachment hashes and sender IP addresses of the reported messages, and the hashes of attachments
    /// Defender flagged. A message that has links or attachments, and none listed, says so: the tables don't fill at the same
    /// moment. So does an attachment without a hash, or a link without an address. Links come last, because there can be hundreds, and what's past the limit is cut off.
    /// </summary>
    public static string MessageArtefacts(IReadOnlyCollection<string> networkMessageIds, TimeSpan window) =>
        $"""
        {Kql.Let("ids", networkMessageIds.Select(i => i.ToLowerInvariant()).ToArray())}
        let since = ago({Kql.Minutes(window)});
        let links = EmailUrlInfo | where Timestamp > since | extend _msgId = tolower(NetworkMessageId) | where _msgId in (ids);
        let files = EmailAttachmentInfo | where Timestamp > since | extend _msgId = tolower(NetworkMessageId) | where _msgId in (ids);
        let mail = EmailEvents | where Timestamp > since | extend _msgId = tolower(NetworkMessageId) | where _msgId in (ids);
        union
            (links | project Kind = "domain", Value = tolower(UrlDomain)),
            (links | project Kind = "url", Value = Url),
            (files | project Kind = "sha256", Value = tolower(SHA256)),
            (files | where isnotempty(ThreatTypes) | project Kind = "flagged", Value = iff(isempty(SHA256), "no hash", tolower(SHA256))),
            (mail | project Kind = "ip", Value = iff(isnotempty(SenderIPv4), SenderIPv4, SenderIPv6)),
            (mail | where UrlCount > 0 and _msgId !in ((links | project _msgId)) | project Kind = "unlisted", Value = "links"),
            (mail | where AttachmentCount > 0 and _msgId !in ((files | project _msgId)) | project Kind = "unlisted", Value = "attachments"),
            (links | where isempty(Url) | project Kind = "unlisted", Value = "links"),
            (files | where isempty(SHA256) | project Kind = "unlisted", Value = "attachments")
        | where isnotempty(Value)
        | distinct Kind, Value
        | order by Kind asc
        | take {(MaxArtefacts + 1).ToString(CultureInfo.InvariantCulture)}
        """;

    /// <summary>
    /// Whose devices have had these attachments (DESIGN.md 7.1 step 6). Outlook writes one to disk when it's opened or saved,
    /// and a program shows up again when it runs. Only for flagged ones: opening a mail also writes the logo in its signature.
    /// </summary>
    public static string AttachmentOpens(IReadOnlyCollection<string> hashes, TimeSpan window) =>
        $"""
        {Kql.Let("hashes", hashes.Select(h => h.ToLowerInvariant()).ToArray())}
        let since = ago({Kql.Minutes(window)});
        union
            (DeviceFileEvents | where Timestamp > since | where SHA256 in~ (hashes) | project Timestamp, DeviceId, DeviceName, Upn = tolower(InitiatingProcessAccountUpn)),
            (DeviceProcessEvents | where Timestamp > since | where SHA256 in~ (hashes) | project Timestamp, DeviceId, DeviceName, Upn = tolower(AccountUpn))
        | summarize Timestamp = min(Timestamp), DeviceName = take_any(DeviceName) by DeviceId, Upn
        | take {(MaxPeople + 1).ToString(CultureInfo.InvariantCulture)}
        """;

    /// <summary>Rows read of who clicked, or who opened. The query returns one more when there are more, so the caller can tell.</summary>
    public const int MaxPeople = 1000;

    /// <summary>
    /// Who clicked URLs from these messages since delivery (DESIGN.md 7.1 step 5). One row for the same click repeated, and
    /// whoever reached the URL first: those are the people to follow up, so they mustn't be the ones cut off.
    /// <c>IsClickedThrough</c> is documented as a bool and compared with "0" in the same place, so it's read as text.
    /// </summary>
    public static string UrlClicks(IReadOnlyCollection<string> networkMessageIds, TimeSpan window) =>
        $"""
        {Kql.Let("ids", networkMessageIds.Select(i => i.ToLowerInvariant()).ToArray())}
        UrlClickEvents
        | where Timestamp > ago({Kql.Minutes(window)})
        | where tolower(NetworkMessageId) in (ids)
        | extend ClickedThrough = iff(tostring(IsClickedThrough) in~ ("1", "true"), "yes", "no")
        | summarize Timestamp = min(Timestamp) by AccountUpn, Url, ActionType, ClickedThrough, ThreatTypes, NetworkMessageId
        | extend Blocked = iff(ClickedThrough == "yes" or ActionType in~ ({string.Join(", ", UrlClick.ReachedActions.Select(a => $"\"{a}\""))}), 0, 1)
        | order by Blocked asc, Timestamp asc
        | take {(MaxPeople + 1).ToString(CultureInfo.InvariantCulture)}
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
    /// <c>let title = ...</c> doesn't parse (found against a real workspace). Every identifier on an alert entity is
    /// compared, not just the first one present. Since 1 July 2026 Sentinel stores an analytics rule's account as the UPN
    /// prefix in <c>Name</c> with the domain in <c>UPNSuffix</c>, plus the full <c>UserPrincipalName</c>, so an account
    /// without <c>AadUserId</c> is matched on <c>Name@UPNSuffix</c>.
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
            | extend _name = tostring(entity.Name), _suffix = tostring(entity.UPNSuffix)
            | extend _candidates = pack_array(tostring(entity.AadUserId), tostring(entity.UserPrincipalName), tostring(entity.Upn),
                iff(isnotempty(_name) and isnotempty(_suffix), iff(_name contains "@", _name, strcat(_name, "@", _suffix)), ""),
                tostring(entity.MdatpDeviceId), tostring(entity.Address), tostring(entity.Url), tostring(entity.Value), tostring(entity.DomainName))
            | mv-expand v = _candidates to typeof(string)
            | extend v = tolower(v)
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

    /// <summary>
    /// One row for each thing a run did. A row can arrive twice: its upload is tried again when the answer to it got lost, and
    /// Durable repeats a step when the app stops right after it. Undoing one mail from several folders gives rows that differ
    /// only in their time and are different things, so for undo only an exact copy goes. The workbook has the same line.
    /// </summary>
    public const string OncePerAction = """
        | summarize arg_min(TimeGenerated, *) by CorrelationId, IdempotencyKey, Action, Result, ErrorCode, Apart = iff(Action endswith ":rollback", TimeGenerated, datetime(null))
        """;

    /// <summary>
    /// Rows for actions Defender accepted that then didn't happen. Each still has its earlier "Succeeded" row, which would count
    /// as an action taken.
    /// </summary>
    private static string NotApplied(TimeSpan window) =>
        $"""let notApplied = SoarAudit_CL | where TimeGenerated > ago({Kql.Minutes(window)}) and ErrorCode == "{GuardCodes.NotApplied}" | project CorrelationId, IdempotencyKey, Result = "Succeeded" | distinct CorrelationId, IdempotencyKey, Result;""";

    /// <summary>
    /// Other incidents that count on what an undo would lift: the kit did the same to the same target for them, or found it done
    /// already. Not when it was undone since, nor when they were closed as a false alarm.
    /// </summary>
    public static string AlsoRelyingOn(IReadOnlyCollection<string> incidentArmIds, IReadOnlyCollection<string> actions, IReadOnlyCollection<string> targets, TimeSpan window) =>
        $"""
        {Kql.Let("mine", incidentArmIds.Select(i => i.ToLowerInvariant()).ToArray())}
        {Kql.Let("undoing", actions.ToArray())}
        {Kql.Let("targets", targets.Select(t => t.ToLowerInvariant()).ToArray())}
        {NotApplied(window)}
        let rows = materialize(SoarAudit_CL
            | where TimeGenerated > ago({Kql.Minutes(window)})
            | extend _target = tolower(Target), _action = tostring(split(Action, ":")[0])
            | where _target in (targets) and _action in (undoing)
            | join kind=leftanti notApplied on CorrelationId, IdempotencyKey, Result);
        let lifted = rows | where Action endswith ":rollback" and Result == "Succeeded" | summarize LiftedAt = max(TimeGenerated) by _action, _target;
        rows
        | where Action == _action and tolower(IncidentId) !in (mine)
        | where Result == "Succeeded" or ErrorCode in ("{GuardCodes.AlreadySet}", "{GuardCodes.AlreadyPending}")
        | join kind=leftouter lifted on _action, _target
        | where isnull(LiftedAt) or TimeGenerated > LiftedAt
        | extend IncidentName = tolower(tostring(split(IncidentId, "/")[-1]))
        | distinct IncidentName, _action, _target
        | join kind=leftouter (SecurityIncident | summarize arg_max(TimeGenerated, IncidentNumber, Status, Classification) by IncidentName = tolower(IncidentName)) on IncidentName
        | where not(Status =~ "Closed" and Classification in~ ("FalsePositive", "BenignPositive"))
        | project ActionName = _action, Target = _target, IncidentName, IncidentNumber, Status
        | order by IncidentNumber desc
        | take 500
        """;

    /// <summary>Audit rows for the weekly report (DESIGN.md 7.11). Columns as in DESIGN.md 9.5.</summary>
    public static string AuditSummary(TimeSpan window) =>
        $"""
        {NotApplied(window)}
        SoarAudit_CL
        | where TimeGenerated > ago({Kql.Minutes(window)})
        | join kind=leftanti notApplied on CorrelationId, IdempotencyKey, Result
        {OncePerAction}
        | extend Response = Action !in ({NotAResponse})
        | summarize Actions = countif(Response and Result == "Succeeded"),
            Approved = countif(Response and Result == "Succeeded" and isnotempty(ApprovedBy)),
            TimedOut = countif(Response and ErrorCode == "timed-out"),
            Denied = countif(Response and ErrorCode in ("denied", "not-approver", "self-approval")),
            Failures = countif(Response and Result == "Failed"),
            SkippedProtected = countif(Response and ErrorCode == "protected"),
            DryRun = countif(Response and Result == "DryRun"),
            DryRunActions = make_set_if(Action, Response and Result == "DryRun", 20),
            CardsFailed = countif((Action == "{ActionNames.NotifyTeams}" and Result == "Failed") or ErrorCode == "approval-request-failed")
        """;

    /// <summary>
    /// One row per data connector and automation rule that reported its health, failing ones first (DESIGN.md 7.11). No rows
    /// means health monitoring is off, not that all is well. A connector reports hourly, so one that has said nothing for a
    /// day was removed, switched off, or is too broken to say so. A rule reports only when it runs.
    /// </summary>
    public static string Health(TimeSpan window) =>
        $"""
        // The empty datatable keeps the query valid in a workspace that has no SentinelHealth table yet.
        union isfuzzy=true (datatable(TimeGenerated: datetime, OperationName: string, SentinelResourceId: string, SentinelResourceName: string, SentinelResourceType: string, Status: string)[]), SentinelHealth
        | where TimeGenerated > ago({Kql.Minutes(window)})
        | where (OperationName == "Data fetch status change" and Status in ("Success", "Failure")) or OperationName == "Automation rule run"
        | summarize Failures = countif(Status != "Success"), arg_max(TimeGenerated, Status) by SentinelResourceType, SentinelResourceName, SentinelResourceId
        | extend Silent = iff(SentinelResourceType == "Data connector" and TimeGenerated <= ago(1d), 1, 0)
        | project Type = SentinelResourceType, Name = SentinelResourceName, Failures, Failing = iff(Status != "Success", 1, 0), Silent, LastReport = TimeGenerated
        | order by Failing desc, Silent desc, Failures desc, Name asc
        | take 1000
        """;

    /// <summary>
    /// What the kit blocked in Defender that stops being blocked within the next week, going by when it was blocked. Leaves out
    /// blocks that were undone since.
    /// </summary>
    public static string BlocksEnding(int expiryDays)
    {
        var days = Math.Max(1, expiryDays);
        var (all, ending) = (Kql.Minutes(TimeSpan.FromDays(days)), Kql.Minutes(TimeSpan.FromDays(Math.Max(0, days - 7))));
        return $"""
            let undone = SoarAudit_CL | where TimeGenerated > ago({all}) and Action == "{ActionNames.BlockIndicator}:rollback" and Result == "Succeeded" | distinct Target;
            SoarAudit_CL
            | where TimeGenerated > ago({all}) and Action == "{ActionNames.BlockIndicator}" and Result == "Succeeded"
            | where Target !in (undone)
            | summarize Blocked = max(TimeGenerated) by Target
            | where Blocked <= ago({ending})
            | order by Blocked asc
            | take 200
            """;
    }

    /// <summary>Incidents by severity, and mean minutes from creation to the kit's first successful action.</summary>
    public static string IncidentSummary(TimeSpan window) =>
        $"""
        let since = ago({Kql.Minutes(window)});
        {NotApplied(window)}
        // SoarAudit_CL.IncidentId is the incident ARM ID; its last segment is SecurityIncident.IncidentName.
        let firstAction = SoarAudit_CL | where TimeGenerated > since and Result == "Succeeded" and Action !in ({NotAResponse})
            | join kind=leftanti notApplied on CorrelationId, IdempotencyKey, Result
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
