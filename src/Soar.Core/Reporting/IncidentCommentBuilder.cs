using System.Globalization;
using System.Text;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;

namespace Soar.Core.Reporting;

/// <summary>Outcome of one planned step, for write-back.</summary>
/// <param name="NotRun">True when the workflow decided the outcome without running the action (refused while planning, or
/// the approval timed out, was denied or refused), so the action wrote no audit row and the write-back must.</param>
public sealed record StepOutcome(PlannedStep Step, ActionResult Result, string? ApprovedBy = null, bool NotRun = false);

/// <summary>
/// Builds the single incident comment (HTML, which Sentinel renders) and the tags written at the end of
/// every orchestration (DESIGN.md 5.6). Every value from the incident is HTML-encoded.
/// </summary>
public static class IncidentCommentBuilder
{
    public const int MaxCommentLength = 30_000;

    public static string Build(IncidentContext incident, ResponsePlan plan, SoarMode mode, IReadOnlyList<StepOutcome> outcomes, string correlationId)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(outcomes);

        var sb = new StringBuilder();
        sb.Append("<p><b>SOAR ").Append(E(plan.Playbook)).Append("</b> (mode ").Append(mode).Append(", correlation ").Append(E(correlationId)).Append(")</p>");

        sb.Append("<p><b>Entities</b>: ")
            .Append(incident.Accounts.Count).Append(" account(s), ")
            .Append(incident.Hosts.Count).Append(" host(s), ")
            .Append(incident.Indicators.Count).Append(" indicator(s) (")
            .Append(incident.Indicators.Count(i => i.ThreatIntelMatch)).Append(" with TI match), ")
            .Append(incident.MailMessages.Count).Append(" message(s)</p>");

        if (outcomes.Count > 0)
        {
            var summary = FormatOutcomeSummary(outcomes);
            sb.Append("<p><b>Actions</b>").Append(summary.Length > 0 ? $" ({summary})" : "").Append("</p><ul>");
            foreach (var o in outcomes)
            {
                sb.Append("<li>").Append(E(o.Step.Describe())).Append(" on <code>").Append(E(Cards.SoarCards.TargetName(o.Step, incident))).Append("</code>").Append(E(Whose(o.Step))).Append(": ")
                    .Append(o.Result.Status).Append(". ").Append(E(o.Result.Message));
                if (!string.IsNullOrWhiteSpace(o.ApprovedBy))
                {
                    sb.Append(" Approved by ").Append(E(o.ApprovedBy)).Append('.');
                }

                sb.Append("</li>");
            }

            sb.Append("</ul>");
            // Defender lists what it was asked to do on a device or to an email, and how that went.
            if (outcomes.Any(o => o.Step.TargetKind is TargetKind.Device or TargetKind.Email && o.Result.Status is ActionStatus.Succeeded or ActionStatus.Failed))
            {
                sb.Append("<p>Follow device and email actions in the <a href=\"").Append(Cards.SoarCards.ActionCentreUrl).Append("\">Defender action centre</a>.</p>");
            }
        }
        else
        {
            sb.Append("<p>No response actions.</p>");
        }

        AppendPortalLinks(sb, incident);

        if (incident.Enrichment is { } enrichment)
        {
            AppendEnrichment(sb, enrichment);
        }

        AppendList(sb, "Notes", plan.Notes);
        AppendList(sb, "Rejected entities", incident.RejectedEntities);

        var html = sb.ToString();
        return html.Length <= MaxCommentLength ? html : TruncateHtml(html, MaxCommentLength);
    }

    private static string FormatOutcomeSummary(IReadOnlyList<StepOutcome> outcomes)
    {
        var counts = new (ActionStatus Status, string Label)[]
        {
            (ActionStatus.Succeeded, "succeeded"),
            (ActionStatus.Failed, "failed"),
            (ActionStatus.Skipped, "skipped"),
            (ActionStatus.DryRun, "dry-run"),
            (ActionStatus.Duplicate, "duplicate"),
            (ActionStatus.Disabled, "disabled"),
        };

        var parts = new List<string>();
        foreach (var (status, label) in counts)
        {
            var count = outcomes.Count(o => o.Result.Status == status);
            if (count > 0)
            {
                parts.Add(string.Create(CultureInfo.InvariantCulture, $"{count} {label}"));
            }
        }

        return string.Join(", ", parts);
    }

    private static void AppendPortalLinks(StringBuilder sb, IncidentContext incident)
    {
        const int MaxLinksPerKind = 5;
        var links = new List<(string Label, string Url)>();

        var seenUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var users = incident.Accounts.Select(a => (Id: a.ObjectId, Label: a.Upn ?? a.ObjectId))
            .Concat((incident.Enrichment?.Users ?? []).Select(u => (Id: (string?)u.TargetId, Label: (string?)(u.UserPrincipalName ?? u.TargetId))));
        var userLinks = 0;
        foreach (var (id, label) in users)
        {
            if (userLinks >= MaxLinksPerKind || SoarCards.EntraUserUrl(id) is not { } url || !CardText.IsSafeLink(url) || !seenUsers.Add(url))
            {
                continue;
            }

            links.Add(($"{label ?? id} (Entra)", url));
            userLinks++;
        }

        var seenDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var devices = incident.Hosts.Select(h => (Id: h.MachineId, Label: h.HostName ?? h.MachineId))
            .Concat((incident.Enrichment?.Devices ?? []).Select(d => (Id: (string?)d.MachineId, Label: (string?)(d.ComputerDnsName ?? d.MachineId))));
        var deviceLinks = 0;
        foreach (var (id, label) in devices)
        {
            if (deviceLinks >= MaxLinksPerKind || SoarCards.DefenderDeviceUrl(id) is not { } url || !CardText.IsSafeLink(url) || !seenDevices.Add(url))
            {
                continue;
            }

            links.Add(($"{label ?? id} (Defender)", url));
            deviceLinks++;
        }

        if (links.Count == 0)
        {
            return;
        }

        sb.Append("<p><b>Quick links</b>: ");
        for (var i = 0; i < links.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(" · ");
            }

            sb.Append("<a href=\"").Append(E(links[i].Url)).Append("\">").Append(E(links[i].Label)).Append("</a>");
        }

        sb.Append("</p>");
    }

    private const string TruncatedSuffix = "… (truncated)";

    public static string TruncateHtml(string html, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(html);
        if (maxLength <= 0)
        {
            return "";
        }

        if (html.Length <= maxLength)
        {
            return html;
        }

        if (maxLength <= TruncatedSuffix.Length)
        {
            return TruncatedSuffix[..maxLength];
        }

        var cut = maxLength - TruncatedSuffix.Length;
        if (cut > 0 && char.IsHighSurrogate(html[cut - 1]))
        {
            cut--;
        }

        if (cut > 0)
        {
            var lastOpen = html.LastIndexOf('<', cut - 1);
            var lastClose = html.LastIndexOf('>', cut - 1);
            if (lastOpen > lastClose)
            {
                cut = lastOpen;
            }
        }

        if (cut > 0)
        {
            var lastAmp = html.LastIndexOf('&', cut - 1);
            var lastSemi = html.LastIndexOf(';', cut - 1);
            if (lastAmp > lastSemi && cut - lastAmp <= 12)
            {
                cut = lastAmp;
            }
        }

        if (cut > 0 && char.IsHighSurrogate(html[cut - 1]))
        {
            cut--;
        }

        return html[..cut] + TruncatedSuffix;
    }

    /// <summary>One message is several actions when its copies were in different folders, so say which mailboxes each is about.</summary>
    private static string Whose(Decisions.PlannedStep step) =>
        step.Parameters?.GetValueOrDefault(Actions.Email.SoftDeleteEmailAction.RecipientsParameter) is { Length: > 0 } recipients ? $" for {Cards.SoarCards.Mailboxes(recipients, 20)}" : "";

    private const int MaxTagLength = 100;
    private const string ApprovedByPrefix = "soar-approved-by:";
    private const string SkippedPrefix = "soar-skipped:";

    /// <summary>Tags from DESIGN.md 5.6: <c>soar-actioned</c>, <c>soar-approved-by:&lt;upn&gt;</c>, <c>soar-skipped:&lt;reason&gt;</c>, <c>soar-failed</c>, <c>soar-dryrun</c>.</summary>
    /// <summary>Whether the actions Defender had accepted took effect.</summary>
    public static string Confirmation(IncidentContext incident, string playbook, IReadOnlyList<StepOutcome> outcomes, string correlationId)
    {
        ArgumentNullException.ThrowIfNull(outcomes);
        return $"<p><b>SOAR {E(playbook)}</b>: did the device actions take effect? (correlation {E(correlationId)})</p><ul>"
            + string.Concat(outcomes.Select(o => $"<li>{E(o.Step.Describe())} on <code>{E(Cards.SoarCards.TargetName(o.Step, incident))}</code>: {E(o.Result.Message)}</li>")) + "</ul>";
    }

    public static IReadOnlyList<string> Tags(SoarMode mode, IReadOnlyList<StepOutcome> outcomes)
    {
        ArgumentNullException.ThrowIfNull(outcomes);
        var tags = new SortedSet<string>(StringComparer.Ordinal);
        if (mode == SoarMode.DryRun)
        {
            tags.Add("soar-dryrun");
        }

        foreach (var o in outcomes)
        {
            switch (o.Result.Status)
            {
                // A Teams card, a tag or a task isn't a response action, so it doesn't make the incident "actioned".
                case ActionStatus.Succeeded when ActionNames.NotAResponse.Contains(o.Step.ActionName):
                    break;
                // An undo with nothing else done shouldn't read as a new response.
                case ActionStatus.Succeeded when o.Step.Undo is not null:
                    tags.Add("soar-undone");
                    break;
                case ActionStatus.Succeeded:
                    tags.Add("soar-actioned");
                    if (SanitizeTagSegment(o.ApprovedBy, MaxTagLength - ApprovedByPrefix.Length) is { } approver)
                    {
                        tags.Add(ApprovedByPrefix + approver.ToLowerInvariant());
                    }

                    break;
                case ActionStatus.Failed:
                    tags.Add("soar-failed");
                    break;
                case ActionStatus.Skipped when SanitizeTagSegment(o.Result.ErrorCode, MaxTagLength - SkippedPrefix.Length) is { } code:
                    tags.Add(SkippedPrefix + code);
                    break;
            }
        }

        return [.. tags];
    }

    private static string? SanitizeTagSegment(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value) || maxLength <= 0)
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        var pendingSeparator = false;
        foreach (var c in value)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                if (sb.Length > 0)
                {
                    pendingSeparator = true;
                }

                continue;
            }

            var needed = (pendingSeparator ? 1 : 0) + (char.IsHighSurrogate(c) ? 2 : 1);
            if (sb.Length + needed > maxLength)
            {
                break;
            }

            if (pendingSeparator)
            {
                sb.Append('-');
                pendingSeparator = false;
            }

            sb.Append(c);
        }

        return sb.Length == 0 ? null : sb.ToString();
    }

    /// <summary>The 7.2 enrichment block: one line per user, sign-in summary, device, TI match and related incident.</summary>
    private static void AppendEnrichment(StringBuilder sb, IncidentEnrichment e)
    {
        var lines = new List<string>();
        lines.AddRange(e.Users.Select(u =>
            $"User {u.UserPrincipalName ?? u.TargetId}: {(u.AccountEnabled ? "enabled" : "disabled")}, risk {u.RiskLevel ?? "unknown"}"
            + (u.Department is null ? "" : $", {u.Department}") + (u.JobTitle is null ? "" : $", {u.JobTitle}")
            + (u.DirectoryRoles.Count > 0 ? $", roles: {string.Join(", ", u.DirectoryRoles)}" : ", no directory roles")));
        lines.AddRange(e.Users.Select(u => Cards.SoarCards.DescribeRisk(u, 5)).OfType<string>());
        lines.AddRange(e.SignIns.Select(s => string.Create(CultureInfo.InvariantCulture,
            $"Sign-ins for {s.UserPrincipalName}: {s.SignIns} ({s.Failures} failed); countries {Join(s.Countries)}; IPs {Join(s.IpAddresses)}; apps {Join(s.Applications)}")
            + (s.LastSignIn is { } last ? string.Create(CultureInfo.InvariantCulture, $"; last {last:yyyy-MM-dd HH:mm} UTC") : "")));
        lines.AddRange(e.Devices.Select(d =>
            $"Device {d.ComputerDnsName ?? d.MachineId}: {d.OsPlatform ?? "unknown OS"}, risk {d.RiskScore ?? "unknown"}, exposure {d.ExposureLevel ?? "unknown"}, "
            + $"health {d.HealthStatus ?? "unknown"}, group {d.DeviceGroup ?? "none"}"
            + (d.VpnAddress is null ? "" : $", VPN {d.VpnAddress}")
            + (d.Tags.Count > 0 ? $", tags {Join(d.Tags)}" : "")));
        lines.AddRange(e.Files.Select(Cards.SoarCards.DescribeFile));
        lines.AddRange(e.ThreatIntelMatches.Select(v => $"Threat intel match: {v}"));
        if (e.Email is { } email)
        {
            lines.Add(string.Create(CultureInfo.InvariantCulture, $"Email: {email.Copies.Count} cop{(email.Copies.Count == 1 ? "y" : "ies")} still in mailboxes ({email.Copies.Count(c => c.IsNearCopy)} near copies)")
                + (email.ClicksChecked ? string.Create(CultureInfo.InvariantCulture, $"; {email.Clicks.Count} click(s), {email.Clicks.Count(c => c.Reached)} reached the URL") : "; clicks not checked"));
            var auth = email.Copies.Select(c => c.Authentication).FirstOrDefault(a => a is not null);
            if (auth is not null)
            {
                lines.Add($"Authentication: SPF {auth.Spf ?? "?"}, DKIM {auth.Dkim ?? "?"}, DMARC {auth.Dmarc ?? "?"}, composite {auth.CompAuth ?? "?"}");
            }

            lines.AddRange(email.Opened.Take(10).Select(o => $"{o.UserPrincipalName ?? "Somebody"} opened, saved or ran a flagged attachment on {o.DeviceName}"
                + (o.Timestamp is { } at ? string.Create(CultureInfo.InvariantCulture, $" ({at:yyyy-MM-dd HH:mm} UTC)") : "")));
            lines.AddRange(email.Clicks.Where(c => c.Reached).Take(10).Select(c => string.Create(CultureInfo.InvariantCulture, $"{c.UserPrincipalName} reached {c.Url} ({c.Describe()}, {c.Timestamp:yyyy-MM-dd HH:mm} UTC)")));
        }

        lines.AddRange(e.InboxRules.Select(r =>
            $"Inbox rule \"{r.DisplayName}\" for {r.UserTarget} ({(r.IsEnabled ? "enabled" : "disabled")}): {r.Summary}"
            + (r.Suspicious ? $". Suspicious: {string.Join("; ", r.Reasons)}" : "")));
        lines.AddRange(e.OAuthGrants.Select(g =>
            $"{g.AppName ?? g.AppId} ({g.Publisher ?? "unknown publisher"}) granted {g.ConsentType} for {g.PrincipalUpn ?? g.PrincipalId ?? "all users"}: {string.Join(' ', g.Scopes)}"
            + (g.HighRiskScopes.Count > 0 ? $". High risk: {string.Join(' ', g.HighRiskScopes)}" : "")));
        lines.AddRange(e.RelatedIncidents.Take(10).Select(r => string.Create(CultureInfo.InvariantCulture,
            $"Related incident #{r.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? r.IncidentName} {r.Title} ({r.Severity}, {r.Status}, {r.CreatedTime:yyyy-MM-dd})")
            + (r.SameAlerts ? ", same alerts" : "") + (r.SharedEntities is { Count: > 0 } se ? $", shares {Join(se)}" : "")));
        lines.AddRange(e.ProtectedAccounts.Select(a => $"Protected identity: {a}"));
        foreach (var lookup in e.Lookups)
        {
            lines.Add($"Lookup {lookup.Name}: {lookup.Rows} row(s)");
            lines.AddRange(lookup.Samples.Select(s => $"{lookup.Name}: {s}"));
        }

        if (lines.Count > 0)
        {
            AppendList(sb, $"Enrichment ({string.Join(", ", e.Sources)})", lines);
        }
    }

    private static string Join(IEnumerable<string> values)
    {
        var list = values.ToList();
        return list.Count == 0 ? "none" : string.Join(", ", list);
    }

    private static void AppendList(StringBuilder sb, string title, IReadOnlyList<string> items)
    {
        if (items.Count == 0)
        {
            return;
        }

        sb.Append("<p><b>").Append(E(title)).Append("</b></p><ul>");
        foreach (var item in items)
        {
            sb.Append("<li>").Append(E(item)).Append("</li>");
        }

        sb.Append("</ul>");
    }

    private static string E(string value) => CardText.Html(value);
}
