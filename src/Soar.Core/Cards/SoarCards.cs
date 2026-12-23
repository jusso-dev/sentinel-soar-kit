using System.Globalization;
using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;

namespace Soar.Core.Cards;

/// <summary>What the weekly report shows (DESIGN.md 7.11).</summary>
public sealed record WeeklyReport(
    DateTimeOffset From,
    DateTimeOffset To,
    int Incidents,
    int High,
    int Medium,
    int Low,
    int Informational,
    int ActionsTaken,
    int Approved,
    int TimedOut,
    int Denied,
    int Failures,
    int SkippedProtected,
    int DryRunActions,
    double? MeanMinutesToContain,
    IReadOnlyList<string> ActionsStillInDryRun,
    string Mode,
    IReadOnlyList<string> Notes);

public enum NotifyKind
{
    Severity,
    BreakGlass,
    PrivilegedRole,

    /// <summary>A card a JSON playbook asked for, with its own message.</summary>
    Playbook,
}

/// <summary>Builds the kit's Teams cards (DESIGN.md 5.5, 6.6, 7.3, 7.7, 7.8, 7.11).</summary>
public static class SoarCards
{
    public const string TenantAllowBlockListUrl = "https://security.microsoft.com/tenantAllowBlockList";

    /// <summary>Approval card. Action.Submit data is <c>{"action":"approve"}</c> or <c>{"action":"deny"}</c>; the comment input id is <c>comment</c>.</summary>
    public static JsonObject Approval(ApprovalRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var incident = request.Incident;
        var card = new AdaptiveCardBuilder()
            .Heading($"SOAR approval needed: {request.Severity} incident", request.Severity == IncidentSeverity.High ? "Attention" : "Warning")
            .Text(request.IncidentTitle, max: 300)
            .Fact("Incident", incident?.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? Tail(request.IncidentArmId))
            .Fact("Playbook", request.Playbook)
            .Fact("Decide within", FormatDuration(request.Timeout))
            .Heading("Proposed actions", size: "Default")
            .List(request.Steps.Select(DescribeStep));

        if (incident?.Enrichment is { } enrichment)
        {
            AddEnrichment(card, enrichment);
        }

        var senders = incident?.MailMessages.Select(m => m.Sender).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList() ?? [];
        if (senders.Count > 0)
        {
            card.Heading("Block the sender (manual)", size: "Default")
                .Text("In the Defender portal: Tenant Allow/Block List, Senders, Block. Or in Exchange Online PowerShell:", subtle: true)
                .List(senders.Select(s => $"New-TenantAllowBlockListItems -ListType Sender -Block -Entries \"{s}\" -ExpirationDate {(incident?.Enrichment?.EnrichedAt ?? DateTimeOffset.UtcNow).AddDays(30):yyyy-MM-dd}"), 5, 400)
                .OpenUrl("Tenant Allow/Block List", TenantAllowBlockListUrl);
        }

        if (request.Notes.Count > 0)
        {
            card.Heading("Notes", size: "Default").List(request.Notes, 8, 400);
        }

        card.Text("Only members of SOAR-Approvers can approve, and not for their own account. The responder checks this before acting.", subtle: true)
            .CommentInput()
            .Submit("Approve", new JsonObject { ["action"] = "approve" }, "positive")
            .Submit("Deny", new JsonObject { ["action"] = "deny" }, "destructive")
            .OpenUrl("Open incident", incident?.IncidentUrl);

        return card.Build();
    }

    /// <summary>
    /// Notify card for 7.3 (severity), 7.7 (break-glass), 7.8 (privileged role) and JSON playbooks.
    /// <paramref name="message"/> and <paramref name="playbook"/> are untrusted text and go in TextRuns.
    /// </summary>
    public static JsonObject Notify(IncidentContext incident, NotifyKind kind, IReadOnlyList<string> notes,
        string? message = null, string? playbook = null, bool priority = false)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(notes);
        var (heading, color) = kind switch
        {
            NotifyKind.BreakGlass => ("PRIORITY: break-glass account sign-in", "Attention"),
            NotifyKind.PrivilegedRole => ("PRIORITY: privileged role assigned outside PIM", "Attention"),
            NotifyKind.Playbook when priority => ($"PRIORITY: {incident.Severity} incident", "Attention"),
            _ => ($"{incident.Severity} incident", incident.Severity == IncidentSeverity.High ? "Attention" : "Warning"),
        };
        var pagesSomeone = kind is NotifyKind.BreakGlass or NotifyKind.PrivilegedRole;

        var card = new AdaptiveCardBuilder()
            .Heading(heading, color, pagesSomeone || priority ? "Large" : "Medium")
            .Text(incident.Title, max: 300);
        if (!string.IsNullOrWhiteSpace(message))
        {
            card.Text(message, max: 1000);
        }

        card.Fact("Playbook", playbook)
            .Fact("Incident", incident.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? Tail(incident.IncidentArmId))
            .Fact("Products", string.Join(", ", incident.ProductNames))
            .Fact("Accounts", string.Join(", ", incident.Accounts.Select(a => a.Upn ?? a.ObjectId).Take(5)))
            .Fact("Devices", string.Join(", ", incident.Hosts.Select(h => h.HostName ?? h.MachineId).Take(5)));

        if (pagesSomeone)
        {
            card.Text("The kit takes no action on this account. Someone needs to look now.", color: "Attention");
        }

        if (incident.Enrichment is { } enrichment)
        {
            AddEnrichment(card, enrichment);
        }

        if (notes.Count > 0)
        {
            card.Heading("Notes", size: "Default").List(notes, 6, 300);
        }

        return card.OpenUrl("Open incident", incident.IncidentUrl).Build();
    }

    public static JsonObject Report(WeeklyReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var card = new AdaptiveCardBuilder()
            .Heading("SOAR weekly report")
            .Text($"{report.From:dd MMM yyyy} to {report.To:dd MMM yyyy} (mode {report.Mode})", subtle: true)
            .Fact("Incidents", $"{report.Incidents} (High {report.High}, Medium {report.Medium}, Low {report.Low}, Informational {report.Informational})")
            .Fact("Actions taken", report.ActionsTaken.ToString(CultureInfo.InvariantCulture))
            .Fact("Approved", report.Approved.ToString(CultureInfo.InvariantCulture))
            .Fact("Timed out", report.TimedOut.ToString(CultureInfo.InvariantCulture))
            .Fact("Denied or refused", report.Denied.ToString(CultureInfo.InvariantCulture))
            .Fact("Failures", report.Failures.ToString(CultureInfo.InvariantCulture))
            .Fact("Protected skips", report.SkippedProtected.ToString(CultureInfo.InvariantCulture))
            .Fact("DryRun actions", report.DryRunActions.ToString(CultureInfo.InvariantCulture))
            .Fact("Mean time to contain", report.MeanMinutesToContain is { } m ? $"{m:0} minutes" : "n/a");

        if (report.ActionsStillInDryRun.Count > 0)
        {
            card.Heading("Still in DryRun", size: "Default").List(report.ActionsStillInDryRun, 20, 100);
        }

        if (report.SkippedProtected > 0)
        {
            card.Text("Protected targets were hit this week. Each one should already have been looked at.", color: "Attention");
        }

        if (report.Notes.Count > 0)
        {
            card.Heading("Notes", size: "Default").List(report.Notes, 10, 300);
        }

        return card.Build();
    }

    /// <summary>Plain HTML for the report email. Every value is HTML-encoded.</summary>
    public static string ReportHtml(WeeklyReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        static string E(object? v) => System.Net.WebUtility.HtmlEncode(Convert.ToString(v, CultureInfo.InvariantCulture) ?? "");
        var rows = new (string, object?)[]
        {
            ("Incidents", $"{report.Incidents} (High {report.High}, Medium {report.Medium}, Low {report.Low}, Informational {report.Informational})"),
            ("Actions taken", report.ActionsTaken), ("Approved", report.Approved), ("Timed out", report.TimedOut),
            ("Denied or refused", report.Denied), ("Failures", report.Failures), ("Protected skips", report.SkippedProtected),
            ("DryRun actions", report.DryRunActions),
            ("Mean time to contain", report.MeanMinutesToContain is { } m ? $"{m:0} minutes" : "n/a"),
            ("Still in DryRun", string.Join(", ", report.ActionsStillInDryRun)),
        };
        return $"<h2>SOAR weekly report</h2><p>{E(report.From.ToString("dd MMM yyyy", CultureInfo.InvariantCulture))} to {E(report.To.ToString("dd MMM yyyy", CultureInfo.InvariantCulture))} (mode {E(report.Mode)})</p><table>"
            + string.Concat(rows.Select(r => $"<tr><th align=\"left\">{E(r.Item1)}</th><td>{E(r.Item2)}</td></tr>"))
            + "</table>"
            + (report.Notes.Count > 0 ? "<ul>" + string.Concat(report.Notes.Select(n => $"<li>{E(n)}</li>")) + "</ul>" : "");
    }

    /// <summary>Plain HTML for a playbook's email. Every value is HTML-encoded.</summary>
    public static string NotifyHtml(IncidentContext incident, string? message, string? playbook)
    {
        ArgumentNullException.ThrowIfNull(incident);
        static string E(string? v) => System.Net.WebUtility.HtmlEncode(v ?? "");
        return $"<h2>{E(incident.Severity.ToString())} incident: {E(incident.Title)}</h2><p>{E(message)}</p><table>"
            + $"<tr><th align=\"left\">Incident</th><td>{E(incident.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? Tail(incident.IncidentArmId))}</td></tr>"
            + $"<tr><th align=\"left\">Playbook</th><td>{E(playbook)}</td></tr>"
            + $"<tr><th align=\"left\">Accounts</th><td>{E(string.Join(", ", incident.Accounts.Select(a => a.Upn ?? a.ObjectId).Take(5)))}</td></tr>"
            + $"<tr><th align=\"left\">Devices</th><td>{E(string.Join(", ", incident.Hosts.Select(h => h.HostName ?? h.MachineId).Take(5)))}</td></tr></table>"
            + (incident.IncidentUrl is null ? "" : $"<p><a href=\"{E(incident.IncidentUrl)}\">Open incident</a></p>");
    }

    public static string DescribeStep(PlannedStep step)
    {
        ArgumentNullException.ThrowIfNull(step);
        var shown = step.Parameters?.Where(kv => kv.Key != "summary").Select(kv => $"{kv.Key}: {kv.Value}").ToList() ?? [];
        var detail = shown.Count > 0 ? $" ({string.Join(", ", shown)})" : "";
        var summary = step.Parameters?.GetValueOrDefault("summary");
        // The incident's ARM ID means nothing to an approver.
        var target = step.TargetKind == TargetKind.Incident ? "this incident" : step.TargetId;
        return $"{step.Describe()} on {target}{detail}. {step.Reason}" + (summary is null ? "" : $". {summary}");
    }

    private static void AddEnrichment(AdaptiveCardBuilder card, IncidentEnrichment e)
    {
        var lines = new List<string>();
        lines.AddRange(e.Users.Select(u =>
            $"{u.UserPrincipalName}: {(u.AccountEnabled ? "enabled" : "disabled")}, risk {u.RiskLevel ?? "unknown"}"
            + (u.DirectoryRoles.Count > 0 ? $", roles {string.Join("/", u.DirectoryRoles)}" : "")
            + (u.Department is null ? "" : $", {u.Department}")));
        lines.AddRange(e.SignIns.Select(s =>
            $"{s.UserPrincipalName}: {s.SignIns} sign-ins ({s.Failures} failed) from {string.Join(", ", s.Countries)}"));
        lines.AddRange(e.Devices.Select(d =>
            $"{d.ComputerDnsName ?? d.MachineId}: {d.OsPlatform}, risk {d.RiskScore ?? "unknown"}, exposure {d.ExposureLevel ?? "unknown"}, group {d.DeviceGroup ?? "none"}"));
        if (e.Email is { } email)
        {
            lines.Add($"{email.Copies.Count} copies in mailboxes, {email.Clicks.Count(c => c.Reached)} click(s) that reached the URL");
        }

        lines.AddRange(e.InboxRules.Where(r => r.Suspicious).Select(r => $"Inbox rule \"{r.DisplayName}\" for {r.UserTarget}: {r.Summary}"));
        lines.AddRange(e.OAuthGrants.Select(g => $"{g.AppName ?? g.AppId} consented by {g.PrincipalUpn ?? g.ConsentType}: {string.Join(" ", g.HighRiskScopes)}"));
        lines.AddRange(e.RelatedIncidents.Take(5).Select(r => $"Related: #{r.IncidentNumber} {r.Title} ({r.Status})"));

        if (lines.Count > 0)
        {
            card.Heading("Enrichment", size: "Default").List(lines, 15, 300);
        }
    }

    private static string FormatDuration(TimeSpan t) =>
        t.TotalHours >= 1 ? $"{t.TotalHours:0.#} hours" : $"{t.TotalMinutes:0} minutes";

    private static string Tail(string armId) => armId[(armId.LastIndexOf('/') + 1)..];
}
