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
    IReadOnlyList<string> Notes)
{
    /// <summary>Teams cards, approval cards included, that couldn't be posted.</summary>
    public int CardsFailed { get; init; }

    /// <summary>Data connectors and automation rules that reported their health. Null when it couldn't be read.</summary>
    public int? HealthReporting { get; init; }

    /// <summary>Those whose latest report is a failure, and connectors that stopped reporting, one line each.</summary>
    public IReadOnlyList<string> Failing { get; init; } = [];

    /// <summary>Known-benign rules that have stopped closing incidents, or are about to, one line each.</summary>
    public IReadOnlyList<string> RulesToReview { get; init; } = [];

    /// <summary>What the kit blocked in Defender that stops being blocked within a week.</summary>
    public IReadOnlyList<string> BlocksEnding { get; init; } = [];

    internal string HealthSummary => HealthReporting switch
    {
        null => "couldn't be read",
        0 => "no data",
        { } n when Failing.Count == 0 => string.Create(CultureInfo.InvariantCulture, $"{n} reporting, none failing or silent"),
        { } n => string.Create(CultureInfo.InvariantCulture, $"{Failing.Count} of {n} failing or silent"),
    };
}

public enum NotifyKind
{
    Severity,
    BreakGlass,
    PrivilegedRole,

    /// <summary>A card a JSON playbook asked for, with its own message.</summary>
    Playbook,

    /// <summary>Actions that needed an approval nobody gave or refused. The notes are the actions.</summary>
    Undecided,

    /// <summary>Actions the kit refused because the target is protected (DESIGN.md 9.2), and anything else that run didn't do.</summary>
    ProtectedTarget,

    /// <summary>Actions that failed, or whose target couldn't be checked.</summary>
    NotDone,

    /// <summary>The kit acted, and couldn't write that on the incident. The notes are the actions.</summary>
    NoComment,
}

/// <summary>Builds the kit's Teams cards (DESIGN.md 5.5, 6.6, 7.3, 7.7, 7.8, 7.11).</summary>
public static partial class SoarCards
{
    public const string ActionCentreUrl = "https://security.microsoft.com/action-center/history";
    public const string TenantAllowBlockListUrl = "https://security.microsoft.com/tenantAllowBlockList";
    public const int MaxCardActions = 6;

    /// <summary>Direct Entra ID user profile link for a valid Entra object ID (GUID), or null.</summary>
    public static string? EntraUserUrl(string? objectId) =>
        Validation.EntityValidator.IsGuid(objectId) && Guid.TryParse(objectId, out var id)
            ? $"https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/{id:D}"
            : null;

    /// <summary>Direct Defender XDR device page link for a valid 40-character hex Defender machine ID, or null.</summary>
    public static string? DefenderDeviceUrl(string? machineId) =>
        Validation.EntityValidator.IsMachineId(machineId)
            ? $"https://security.microsoft.com/machinesv2/{machineId!.ToLowerInvariant()}/overview"
            : null;

    /// <summary>
    /// Actions on one approval card. Teams refuses a message over 28 KB, and a list longer than this gets approved without
    /// being read.
    /// </summary>
    public const int MaxStepsPerCard = 20;

    private const int MaxStepText = 400;

    /// <summary>
    /// Teams refuses a card over about 28 KB. Lengths elsewhere are in characters, but an attacker picks some of the text, such
    /// as the name of an inbox rule, and a character can take three bytes.
    /// </summary>
    public const int MaxCardBytes = 27_000;

    /// <summary>Of <see cref="MaxCardBytes"/>, what the actions on an approval card may take. They're never shortened to fit.</summary>
    private const int MaxStepBytes = 14_000;

    /// <summary>The JSON around one line of text on a card.</summary>
    private const int LineOverhead = 170;

    private static readonly System.Text.Json.JsonSerializerOptions AsSent = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>How much of the background to put on a card. The actions, and what went wrong, aren't background.</summary>
    private sealed record Detail(int EnrichmentLines, int EnrichmentLength, int Notes, int NoteLength);

    private static readonly Detail[] Details = [new(15, 300, 10, MaxStepText), new(6, 150, 6, 250), new(0, 0, 4, 200)];

    /// <summary>The card with as much detail as Teams takes.</summary>
    private static JsonObject Fit(Func<Detail, JsonObject> build)
    {
        foreach (var detail in Details[..^1])
        {
            var card = build(detail);
            if (System.Text.Encoding.UTF8.GetByteCount(card.ToJsonString(AsSent)) <= MaxCardBytes)
            {
                return card;
            }
        }

        return build(Details[^1]);
    }

    private static void SayIfShortened(AdaptiveCardBuilder card, Detail detail)
    {
        if (detail != Details[0])
        {
            card.Text("Teams doesn't take a card with all the details, so some are left out. Open the incident for the rest.", subtle: true);
        }
    }

    // Without the names and the warnings, which are short and which the rest of the card leaves room for. Counting them would
    // split a card differently from another release, and a run that was waiting during an update or a rollback could then do
    // steps its card didn't show.
    private static int BytesOnCard(PlannedStep step) =>
        System.Text.Encoding.UTF8.GetByteCount(CardText.Safe("• " + DescribeStep(step), MaxStepText)) + LineOverhead;

    /// <summary>
    /// The steps for each card, in order. A plan can have hundreds: going over the fan-out cap is what sends a long one to
    /// approvers. Actions on the same target stay together where they fit.
    /// </summary>
    public static IReadOnlyList<IReadOnlyList<PlannedStep>> SplitForApproval(IReadOnlyList<PlannedStep> steps)
    {
        ArgumentNullException.ThrowIfNull(steps);
        if (steps.Count == 0)
        {
            return [];
        }

        var cards = new List<List<PlannedStep>> { new() };
        var bytes = 0;
        bool Fits(int count, int size) => cards[^1].Count == 0 || (cards[^1].Count + count <= MaxStepsPerCard && bytes + size <= MaxStepBytes);
        void NewCard()
        {
            cards.Add([]);
            bytes = 0;
        }

        foreach (var target in steps.GroupBy(s => $"{s.TargetKind}|{s.TargetId}", StringComparer.OrdinalIgnoreCase))
        {
            var sized = target.Select(s => (Step: s, Bytes: BytesOnCard(s))).ToList();
            if (!Fits(sized.Count, sized.Sum(s => s.Bytes)))
            {
                NewCard();
            }

            foreach (var (step, size) in sized)
            {
                if (!Fits(1, size))
                {
                    NewCard();
                }

                cards[^1].Add(step);
                bytes += size;
            }
        }

        return cards;
    }

    /// <summary>
    /// A value inside a command somebody will paste into PowerShell. Single quotes: in double ones, <c>$(...)</c> in a
    /// sender's address would run.
    /// </summary>
    public static string PowerShellQuote(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        // PowerShell also ends a single-quoted string at a curly quote; replace control and Unicode line-break
        // characters so a pasted command stays on one line, and strip format/bidi characters so text can't be spoofed.
        return "'" + string.Concat(value.Select(c =>
            char.IsControl(c) || c is '\u2028' or '\u2029' ? " "
            : CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format ? ""
            : c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B' ? new string(c, 2)
            : c.ToString())) + "'";
    }

    /// <summary>Approval card. Action.Submit data is <c>{"action":"approve"}</c> or <c>{"action":"deny"}</c>; the comment input id is <c>comment</c>.</summary>
    public static JsonObject Approval(ApprovalRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Steps);
        ArgumentNullException.ThrowIfNull(request.Notes);
        return Fit(detail => Approval(request, detail));
    }

    private static JsonObject Approval(ApprovalRequest request, Detail detail)
    {
        var incident = request.Incident;
        var card = new AdaptiveCardBuilder()
            .Heading($"SOAR approval needed: {request.Severity} incident", request.Severity == IncidentSeverity.High ? "Attention" : "Warning")
            .Text(request.IncidentTitle, max: 300)
            .Fact("Incident", incident?.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? Tail(request.IncidentArmId))
            .Fact("Playbook", request.Playbook)
            .Fact("Correlation", request.CorrelationId)
            .Fact("Decide within", FormatDuration(request.Timeout))
            .Fact("Card", request.Cards > 1 ? $"{request.Card} of {request.Cards}. The rest follow when this one is answered" : null)
            .Heading($"Proposed actions ({request.Steps.Count})", size: "Default")
            .Text("Approve runs every action listed here, and nothing else.", subtle: true)
            // Never shortened: an approver can't agree to what isn't on the card. SplitForApproval keeps it short enough.
            .List(request.Steps.Select(s => DescribeStep(s, incident)), int.MaxValue, MaxStepText);

        // A line of their own: the list above cuts a long one short, and a warning that's cut off was never given.
        foreach (var step in request.Steps.Where(s => s.Warning is not null))
        {
            card.Text($"CAREFUL, {step.Describe()} on {CardText.Name(TargetName(step, incident))}: {CardText.Safe(step.Warning, MaxStepText)}", color: "Attention");
        }

        var toIsolate = request.Steps.Where(s => s.ActionName == ActionNames.IsolateDevice && s.Undo is null).Select(s => s.TargetId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var onVpn = (incident?.Enrichment?.Devices ?? []).Where(d => d.VpnAddress is not null && toIsolate.Contains(d.MachineId)).ToList();
        foreach (var device in onVpn)
        {
            card.Text(device != onVpn[0] ? $"{device.ComputerDnsName ?? device.MachineId} is on the VPN too ({device.VpnAddress})."
                : $"{device.ComputerDnsName ?? device.MachineId} is on the VPN ({device.VpnAddress}). Isolating it cuts the VPN, so it loses contact with Defender and can't be released from here until it's on another network.", color: "Attention");
        }

        if (incident?.Enrichment is { } enrichment)
        {
            AddEnrichment(card, enrichment, detail);
        }

        SayIfShortened(card, detail);
        var isUndo = string.Equals(request.Playbook, PlaybookTypes.RespondUndo, StringComparison.OrdinalIgnoreCase)
            || (request.Steps.Count > 0 && request.Steps.All(s => s.Undo is not null));
        var senders = isUndo
            ? []
            : incident?.MailMessages.Select(m => m.Sender).Where(Validation.EntityValidator.IsEmailAddress).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList() ?? [];
        if (senders.Count > 0)
        {
            card.Heading("Block the sender (manual)", size: "Default")
                .Text("In the Defender portal: Tenant Allow/Block List, Senders, Block. Or in Exchange Online PowerShell:", subtle: true)
                .List(senders.Select(s => string.Create(CultureInfo.InvariantCulture, $"New-TenantAllowBlockListItems -ListType Sender -Block -Entries {PowerShellQuote(s)} -ExpirationDate {(incident?.Enrichment?.EnrichedAt ?? DateTimeOffset.UtcNow).AddDays(30):yyyy-MM-dd}")), 5, 400)
                .OpenUrl("Tenant Allow/Block List", TenantAllowBlockListUrl);
        }

        if (request.Notes.Count > 0)
        {
            card.Heading("Notes", size: "Default").List(request.Notes, Math.Min(8, detail.Notes), Math.Min(400, detail.NoteLength));
        }

        card.Text("Only members of SOAR-Approvers can approve, and not for their own account. The responder checks this before acting.", subtle: true)
            .CommentInput()
            .Submit("Approve", new JsonObject { ["action"] = "approve" }, "positive")
            .Submit("Deny", new JsonObject { ["action"] = "deny" }, "destructive")
            .OpenUrl("Open incident", incident?.IncidentUrl);

        AddPortalButtons(card, incident, request.Steps);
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
        return Fit(detail => Notify(incident, kind, notes, message, playbook, priority, detail));
    }

    private static JsonObject Notify(IncidentContext incident, NotifyKind kind, IReadOnlyList<string> notes,
        string? message, string? playbook, bool priority, Detail detail)
    {
        var heading = NotifyHeading(incident, kind, priority);
        var color = kind is NotifyKind.BreakGlass or NotifyKind.PrivilegedRole or NotifyKind.ProtectedTarget || priority
            || (kind is NotifyKind.Severity or NotifyKind.Playbook && incident.Severity == IncidentSeverity.High) ? "Attention" : "Warning";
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
            .Fact("Accounts", Some(incident.Accounts.Select(a => a.Upn ?? a.ObjectId)))
            .Fact("Devices", Some(incident.Hosts.Select(h => h.HostName ?? h.MachineId)));

        if (pagesSomeone)
        {
            card.Text("The kit takes no action on this account. Someone needs to look now.", color: "Attention");
        }

        if (incident.Enrichment is { } enrichment)
        {
            AddEnrichment(card, enrichment, detail);
        }

        SayIfShortened(card, detail);
        if (notes.Count > 0)
        {
            var actions = kind is NotifyKind.Undecided or NotifyKind.ProtectedTarget or NotifyKind.NotDone;
            var done = kind == NotifyKind.NoComment;
            card.Heading(actions ? "Not done" : done ? "Done" : "Notes", size: "Default").List(notes, Math.Min(actions || done ? 10 : 6, detail.Notes), Math.Min(actions ? MaxStepText : 300, detail.NoteLength));
            if (actions)
            {
                card.OpenUrl("Defender action centre", ActionCentreUrl);
            }
        }

        card.OpenUrl("Open incident", incident.IncidentUrl);
        AddPortalButtons(card, incident, null);
        return card.Build();
    }

    private static void AddPortalButtons(AdaptiveCardBuilder card, IncidentContext? incident, IReadOnlyList<PlannedStep>? steps)
    {
        if (card.ActionCount < MaxCardActions && SingleUserPortalUrl(incident, steps) is { } entraUrl)
        {
            card.OpenUrl("Open user in Entra", entraUrl);
        }

        if (card.ActionCount < MaxCardActions && SingleDevicePortalUrl(incident, steps) is { } defenderUrl)
        {
            card.OpenUrl("Open device in Defender", defenderUrl);
        }
    }

    private static string? SingleUserPortalUrl(IncidentContext? incident, IReadOnlyList<PlannedStep>? steps)
    {
        var fromSteps = steps?.Where(s => s.TargetKind == TargetKind.User && !string.IsNullOrWhiteSpace(s.TargetId))
            .Select(s => s.TargetId)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .ToList() ?? [];
        if (fromSteps.Count > 0)
        {
            return fromSteps.Count == 1 ? EntraUserUrl(fromSteps[0]) : null;
        }

        if (incident is null)
        {
            return null;
        }

        if (incident.Accounts.Count > 0)
        {
            var distinctAccounts = incident.Accounts
                .Select(a => a.ObjectId ?? a.Upn)
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(2)
                .ToList();
            return distinctAccounts.Count == 1 ? EntraUserUrl(incident.Accounts.FirstOrDefault(a => EntraUserUrl(a.ObjectId) is not null)?.ObjectId) : null;
        }

        var enrichedUsers = incident.Enrichment?.Users
            .Select(u => u.TargetId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .ToList() ?? [];
        return enrichedUsers.Count == 1 ? EntraUserUrl(enrichedUsers[0]) : null;
    }

    private static string? SingleDevicePortalUrl(IncidentContext? incident, IReadOnlyList<PlannedStep>? steps)
    {
        var fromSteps = steps?.Where(s => s.TargetKind == TargetKind.Device && !string.IsNullOrWhiteSpace(s.TargetId))
            .Select(s => s.TargetId)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .ToList() ?? [];
        if (fromSteps.Count > 0)
        {
            return fromSteps.Count == 1 ? DefenderDeviceUrl(fromSteps[0]) : null;
        }

        if (incident is null)
        {
            return null;
        }

        if (incident.Hosts.Count > 0)
        {
            var distinctHosts = incident.Hosts
                .Select(h => h.MachineId ?? h.HostName)
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(2)
                .ToList();
            return distinctHosts.Count == 1 ? DefenderDeviceUrl(incident.Hosts.FirstOrDefault(h => DefenderDeviceUrl(h.MachineId) is not null)?.MachineId) : null;
        }

        var enrichedDevices = incident.Enrichment?.Devices
            .Select(d => d.MachineId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .ToList() ?? [];
        return enrichedDevices.Count == 1 ? DefenderDeviceUrl(enrichedDevices[0]) : null;
    }

    /// <summary>The first line of a notify card, and of its email.</summary>
    public static string NotifyHeading(IncidentContext incident, NotifyKind kind, bool priority)
    {
        ArgumentNullException.ThrowIfNull(incident);
        return kind switch
        {
            NotifyKind.BreakGlass => "PRIORITY: break-glass account sign-in",
            NotifyKind.PrivilegedRole => "PRIORITY: privileged role assigned outside PIM",
            NotifyKind.ProtectedTarget => "PRIORITY: an incident involves a protected account or device",
            NotifyKind.NotDone => $"{(priority ? "PRIORITY: n" : "N")}ot everything was done on a {incident.Severity} incident",
            NotifyKind.Undecided => $"{(priority ? "PRIORITY: n" : "N")}obody decided on a {incident.Severity} incident",
            NotifyKind.NoComment => $"The kit acted on a {incident.Severity} incident and couldn't comment on it",
            NotifyKind.Playbook when priority => $"PRIORITY: {incident.Severity} incident",
            _ => $"{incident.Severity} incident",
        };
    }

    public static JsonObject Report(WeeklyReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var card = new AdaptiveCardBuilder()
            .Heading("SOAR weekly report")
            .Text(string.Create(CultureInfo.InvariantCulture, $"{report.From:dd MMM yyyy} to {report.To:dd MMM yyyy} (mode {report.Mode})"), subtle: true)
            .Fact("Incidents", string.Create(CultureInfo.InvariantCulture, $"{report.Incidents} (High {report.High}, Medium {report.Medium}, Low {report.Low}, Informational {report.Informational})"))
            .Fact("Actions taken", report.ActionsTaken.ToString(CultureInfo.InvariantCulture))
            .Fact("Approved", report.Approved.ToString(CultureInfo.InvariantCulture))
            .Fact("Timed out", report.TimedOut.ToString(CultureInfo.InvariantCulture))
            .Fact("Denied or refused", report.Denied.ToString(CultureInfo.InvariantCulture))
            .Fact("Failures", report.Failures.ToString(CultureInfo.InvariantCulture))
            .Fact("Protected skips", report.SkippedProtected.ToString(CultureInfo.InvariantCulture))
            .Fact("DryRun actions", report.DryRunActions.ToString(CultureInfo.InvariantCulture))
            .Fact("Mean time to contain", FormatMeanMinutes(report.MeanMinutesToContain))
            .Fact("Connectors and rules", report.HealthSummary)
            .Fact("Cards not posted", report.CardsFailed == 0 ? null : report.CardsFailed.ToString(CultureInfo.InvariantCulture));

        if (report.Failing.Count > 0)
        {
            card.Heading("Failing or silent", "Attention", "Default").List(report.Failing, 10, 300)
                .Text("While a data connector is down, the incidents it would raise don't arrive, so nothing responds to them.", subtle: true);
        }

        if (report.RulesToReview.Count > 0)
        {
            card.Heading("Known-benign rules to review", size: "Default").List(report.RulesToReview, 10, 300);
        }

        if (report.BlocksEnding.Count > 0)
        {
            card.Heading($"Defender blocks that end this week ({report.BlocksEnding.Count})", size: "Default")
                .Text("Extend the ones you still need, on the Indicators page of the Defender portal.", subtle: true).List(report.BlocksEnding, 10, 200);
        }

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
        static string E(object? v) => CardText.Html(Convert.ToString(v, CultureInfo.InvariantCulture));
        var rows = new (string, object?)[]
        {
            ("Incidents", string.Create(CultureInfo.InvariantCulture, $"{report.Incidents} (High {report.High}, Medium {report.Medium}, Low {report.Low}, Informational {report.Informational})")),
            ("Actions taken", report.ActionsTaken), ("Approved", report.Approved), ("Timed out", report.TimedOut),
            ("Denied or refused", report.Denied), ("Failures", report.Failures), ("Protected skips", report.SkippedProtected),
            ("DryRun actions", report.DryRunActions),
            ("Mean time to contain", FormatMeanMinutes(report.MeanMinutesToContain)),
            ("Connectors and rules", report.HealthSummary), ("Failing or silent", string.Join("; ", report.Failing)), ("Cards not posted", report.CardsFailed),
            ("Known-benign rules to review", string.Join("; ", report.RulesToReview)),
            ("Defender blocks that end this week", string.Join("; ", report.BlocksEnding)),
            ("Still in DryRun", string.Join(", ", report.ActionsStillInDryRun)),
        };
        return $"<h2>SOAR weekly report</h2><p>{E(report.From.ToString("dd MMM yyyy", CultureInfo.InvariantCulture))} to {E(report.To.ToString("dd MMM yyyy", CultureInfo.InvariantCulture))} (mode {E(report.Mode)})</p><table>"
            + string.Concat(rows.Select(r => $"<tr><th align=\"left\">{E(r.Item1)}</th><td>{E(r.Item2)}</td></tr>"))
            + "</table>"
            + (report.Notes.Count > 0 ? "<ul>" + string.Concat(report.Notes.Select(n => $"<li>{E(n)}</li>")) + "</ul>" : "");
    }

    /// <summary>Plain HTML for a card's email. Every value is HTML-encoded.</summary>
    public static string NotifyHtml(IncidentContext incident, string? message, string? playbook, string? heading = null, IReadOnlyList<string>? notes = null, bool includeEnrichment = true)
    {
        ArgumentNullException.ThrowIfNull(incident);
        static string E(string? v) => CardText.Html(v);
        var enrichment = includeEnrichment && incident.Enrichment is { } e ? EmailEnrichmentLines(e, 10) : [];
        return $"<h2>{E(heading ?? $"{incident.Severity} incident")}: {E(incident.Title)}</h2>"
            + (string.IsNullOrWhiteSpace(message) ? "" : $"<p>{E(message)}</p>")
            + (notes is { Count: > 0 } ? "<ul>" + string.Concat(notes.Select(n => $"<li>{E(n)}</li>")) + "</ul>" : "") + "<table>"
            + $"<tr><th align=\"left\">Incident</th><td>{E(incident.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? Tail(incident.IncidentArmId))}</td></tr>"
            + $"<tr><th align=\"left\">Playbook</th><td>{E(playbook)}</td></tr>"
            + (incident.ProductNames.Count > 0 ? $"<tr><th align=\"left\">Products</th><td>{E(string.Join(", ", incident.ProductNames))}</td></tr>" : "")
            + $"<tr><th align=\"left\">Accounts</th><td>{E(Some(incident.Accounts.Select(a => a.Upn ?? a.ObjectId)))}</td></tr>"
            + $"<tr><th align=\"left\">Devices</th><td>{E(Some(incident.Hosts.Select(h => h.HostName ?? h.MachineId)))}</td></tr></table>"
            + (enrichment.Count > 0 ? "<h3>Enrichment</h3><ul>" + string.Concat(enrichment.Select(l => $"<li>{E(l)}</li>")) + "</ul>" : "")
            + (CardText.IsSafeLink(incident.IncidentUrl) ? $"<p><a href=\"{E(incident.IncidentUrl)}\">Open incident</a></p>" : "");
    }

    /// <summary>The first few names, and how many more there are.</summary>
    private static string Some(IEnumerable<string?> names)
    {
        const int Shown = 5;
        var all = names.OfType<string>().ToList();
        return string.Join(", ", all.Take(Shown)) + (all.Count > Shown ? string.Create(CultureInfo.InvariantCulture, $" and {all.Count - Shown} more") : "");
    }

    /// <summary>A message can have hundreds of recipients. The number is what matters, and has to survive the length limit.</summary>
    private static string Shorten(string key, string value)
    {
        if (key != Actions.Email.SoftDeleteEmailAction.RecipientsParameter)
        {
            return value;
        }

        return Mailboxes(value, 3);
    }

    /// <summary>Whose mailboxes an email action is about: all of them, or how many and the first few.</summary>
    public static string Mailboxes(string? value, int shown)
    {
        var recipients = Actions.Email.SoftDeleteEmailAction.ParseRecipients(value);
        return recipients.Count <= shown ? string.Join(", ", recipients) : $"{recipients.Count} mailboxes ({string.Join(", ", recipients.Take(shown))}, ...)";
    }

    /// <summary>
    /// Who or what an action is about, for a person: the sign-in name, device name or subject, and the ID. Only the ID when the
    /// incident doesn't say. Nobody can tell from an object ID whose account they're about to disable.
    /// </summary>
    public static string TargetName(PlannedStep step, IncidentContext? incident)
    {
        ArgumentNullException.ThrowIfNull(step);
        const int MaxSubject = 80;
        bool Is(string? id) => string.Equals(id, step.TargetId, StringComparison.OrdinalIgnoreCase);
        var name = step.TargetKind switch
        {
            // The incident's ARM ID means nothing to an approver.
            TargetKind.Incident => "this incident",
            // What Entra ID and Defender say first: the incident's own words come from an alert.
            TargetKind.User => incident?.Enrichment?.Users.FirstOrDefault(u => Is(u.TargetId))?.UserPrincipalName
                ?? incident?.Accounts.FirstOrDefault(a => Is(a.ObjectId))?.Upn
                ?? incident?.Enrichment?.OAuthGrants.FirstOrDefault(g => Is(g.PrincipalId))?.PrincipalUpn,
            TargetKind.Device => incident?.Enrichment?.Devices.FirstOrDefault(d => Is(d.MachineId))?.ComputerDnsName
                ?? incident?.Hosts.FirstOrDefault(h => Is(h.MachineId))?.HostName,
            TargetKind.Email when (incident?.MailMessages.FirstOrDefault(m => Is(m.NetworkMessageId))?.Subject
                ?? incident?.Enrichment?.Email?.Copies.FirstOrDefault(c => Is(c.NetworkMessageId))?.Subject) is { Length: > 0 } subject => $"\"{CardText.Safe(subject, MaxSubject)}\"",
            TargetKind.Grant => incident?.Enrichment?.OAuthGrants.FirstOrDefault(g => Is(g.GrantId)) is { } grant
                ? $"{CardText.Name(grant.AppName ?? grant.AppId)} for {grant.PrincipalUpn ?? grant.PrincipalId ?? "everyone"}" : null,
            _ => null,
        };
        return step.TargetKind == TargetKind.Incident ? name! : string.IsNullOrWhiteSpace(name) || Is(name) ? step.TargetId : $"{name} ({step.TargetId})";
    }

    public static string DescribeStep(PlannedStep step, IncidentContext? incident = null)
    {
        ArgumentNullException.ThrowIfNull(step);
        // An app's grant has three more IDs and every scope it asked for, and the app chooses how long that is. The name says whose
        // it is and the summary has the scopes that matter, so with a name the rest only pushes those off the card.
        var named = step.TargetKind == TargetKind.Grant && TargetName(step, incident) != step.TargetId;
        var shown = step.Parameters?.Where(kv => kv.Key != "summary" && !named).Select(kv => $"{kv.Key}: {Shorten(kv.Key, kv.Value)}").ToList() ?? [];
        var detail = shown.Count > 0 ? $" ({string.Join(", ", shown)})" : "";
        var summary = step.Parameters?.GetValueOrDefault("summary");
        return $"{step.Describe()} on {TargetName(step, incident)}{detail}. {step.Reason}" + (summary is null ? "" : $". {summary}");
    }

    private static void AddEnrichment(AdaptiveCardBuilder card, IncidentEnrichment e, Detail detail)
    {
        var lines = EnrichmentLines(e, highSignalFirst: false);
        if (lines.Count > 0 && detail.EnrichmentLines > 0)
        {
            card.Heading("Enrichment", size: "Default").List(lines, detail.EnrichmentLines, detail.EnrichmentLength);
        }
    }

    private static List<string> EmailEnrichmentLines(IncidentEnrichment e, int maxLines)
    {
        var all = EnrichmentLines(e, highSignalFirst: true);
        if (all.Count <= maxLines)
        {
            return all;
        }

        var shown = all.Take(maxLines).ToList();
        shown.Add(string.Create(CultureInfo.InvariantCulture, $"… and {all.Count - maxLines} more"));
        return shown;
    }

    private static List<string> EnrichmentLines(IncidentEnrichment e, bool highSignalFirst)
    {
        var entityLines = new List<string>();
        entityLines.AddRange(e.Users.SelectMany(u => new[]
        {
            $"{u.UserPrincipalName ?? u.TargetId}: {(u.AccountEnabled ? "enabled" : "disabled")}, risk {u.RiskLevel ?? "unknown"}"
                + (u.DirectoryRoles.Count > 0 ? $", roles {string.Join("/", u.DirectoryRoles)}" : "")
                + (u.Department is null ? "" : $", {u.Department}")
                + (u.JobTitle is null ? "" : $", {u.JobTitle}"),
            DescribeRisk(u, 3),
        }).OfType<string>());
        entityLines.AddRange(e.SignIns.Select(s => string.Create(CultureInfo.InvariantCulture,
            $"{s.UserPrincipalName}: {s.SignIns} sign-ins ({s.Failures} failed)")
            + (s.Countries.Count > 0 ? $" from {string.Join(", ", s.Countries)}" : "")));
        entityLines.AddRange(e.Devices.Select(d =>
            $"{d.ComputerDnsName ?? d.MachineId}: {d.OsPlatform ?? "unknown OS"}, risk {d.RiskScore ?? "unknown"}, exposure {d.ExposureLevel ?? "unknown"}"
            + (d.HealthStatus is null ? "" : $", health {d.HealthStatus}")
            + $", group {d.DeviceGroup ?? "none"}"
            + (d.VpnAddress is null ? "" : $", VPN ({d.VpnAddress})")));
        entityLines.AddRange(e.Files.Select(DescribeFile));

        var signalLines = new List<string>();
        signalLines.AddRange(e.ThreatIntelMatches.Take(5).Select(v => $"Threat intel match: {v}"));
        if (e.Email is { } email)
        {
            signalLines.Add(string.Create(CultureInfo.InvariantCulture,
                $"{email.Copies.Count} copies in mailboxes, {email.Clicks.Count(c => c.Reached)} click(s) that reached the URL")
                + (email.Opened.Count > 0 ? string.Create(CultureInfo.InvariantCulture, $", {email.Opened.Count} device/user match(es) with flagged attachments") : ""));
            var auth = email.Copies.Select(c => c.Authentication)
                .FirstOrDefault(a => a is not null && (a.Spf is not null || a.Dkim is not null || a.Dmarc is not null || a.CompAuth is not null));
            if (auth is not null)
            {
                signalLines.Add($"Email auth: SPF {auth.Spf ?? "?"}, DKIM {auth.Dkim ?? "?"}, DMARC {auth.Dmarc ?? "?"}, composite {auth.CompAuth ?? "?"}");
            }

            signalLines.AddRange(email.Opened.Take(3).Select(o => $"{o.UserPrincipalName ?? "Somebody"} opened, saved or ran a flagged attachment on {o.DeviceName}"));
        }

        signalLines.AddRange(e.InboxRules.Where(r => r.Suspicious).Select(r => $"Inbox rule \"{CardText.Name(r.DisplayName)}\" for {r.UserTarget}: {r.Summary}"));
        signalLines.AddRange(e.OAuthGrants.Select(g => $"{CardText.Name(g.AppName ?? g.AppId)} consented by {g.PrincipalUpn ?? g.ConsentType}: {string.Join(" ", g.HighRiskScopes)}"));
        foreach (var lookup in e.Lookups)
        {
            signalLines.Add(string.Create(CultureInfo.InvariantCulture, $"Lookup {lookup.Name}: {lookup.Rows} row(s)"));
            signalLines.AddRange(lookup.Samples.Take(3).Select(s => $"{lookup.Name}: {s}"));
        }

        var relatedLines = e.RelatedIncidents.Take(5).Select(r => string.Create(CultureInfo.InvariantCulture, $"Related: #{r.IncidentNumber} {r.Title} ({r.Status})")).ToList();

        return highSignalFirst
            ? [.. signalLines, .. entityLines, .. relatedLines]
            : [.. entityLines, .. signalLines, .. relatedLines];
    }

    /// <summary>One line on why ID Protection thinks a user is at risk, or null when it has nothing.</summary>
    internal static string? DescribeRisk(UserEnrichment user, int max)
    {
        if (user.RiskDetections.Count == 0)
        {
            return null;
        }

        var shown = user.RiskDetections.Take(max).Select(d =>
        {
            var details = new[]
            {
                d.Level is null or "none" or "hidden" ? null : d.Level,
                d.State is "remediated" or "confirmedCompromised" ? Words(d.State) : null,
                d.DetectedAt is { } at ? string.Create(CultureInfo.InvariantCulture, $"{at.UtcDateTime:yyyy-MM-dd HH:mm} UTC") : null,
                d.Location,
                d.IpAddress,
            }.OfType<string>().ToList();
            return Words(d.Type) + (details.Count == 0 ? "" : $" ({string.Join(", ", details)})");
        });
        return $"Risk detections for {user.UserPrincipalName ?? user.TargetId}: {string.Join("; ", shown)}"
            + (user.RiskDetections.Count > max ? "; and more" : "");
    }

    /// <summary>Graph's camelCase names as words: <c>anonymizedIPAddress</c> becomes "anonymized IP address".</summary>
    private static string Words(string name) =>
        string.Join(' ', WordStart().Split(name).Select(w => w.Length > 1 && w.All(char.IsUpper) ? w : w.ToLowerInvariant()));

    [System.Text.RegularExpressions.GeneratedRegex("(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")]
    private static partial System.Text.RegularExpressions.Regex WordStart();

    /// <summary>One line on how far a file has spread.</summary>
    internal static string DescribeFile(FileEnrichment f)
    {
        var hash = f.Hash.Length > 12 ? f.Hash[..12] + "…" : f.Hash;
        return f.Devices == 0 ? $"File {hash}: no file events on any device in 30 days"
            : string.Create(CultureInfo.InvariantCulture, $"File {hash}: on {f.Devices} device{(f.Devices == 1 ? "" : "s")} ({string.Join(", ", f.DeviceNames.Take(5))}{(f.Devices > Math.Min(5, f.DeviceNames.Count) ? ", …" : "")})")
                + (f.FirstSeen is { } first ? string.Create(CultureInfo.InvariantCulture, $", first seen {first:yyyy-MM-dd HH:mm} UTC") : "");
    }

    private static string FormatMeanMinutes(double? minutes) =>
        minutes is { } m && double.IsFinite(m) && m >= 0
            ? string.Create(CultureInfo.InvariantCulture, $"{m:0} minutes")
            : "n/a";

    internal static string FormatDuration(TimeSpan t)
    {
        if (t <= TimeSpan.Zero)
        {
            return "0 minutes";
        }

        if (t < TimeSpan.FromMinutes(1))
        {
            return "less than 1 minute";
        }

        if (t.TotalHours >= 1)
        {
            var hours = Math.Round(t.TotalHours, 1, MidpointRounding.AwayFromZero);
            return hours == 1 ? "1 hour" : string.Create(CultureInfo.InvariantCulture, $"{hours:0.#} hours");
        }

        var minutes = (int)Math.Round(t.TotalMinutes, MidpointRounding.AwayFromZero);
        return minutes >= 60 ? "1 hour"
            : minutes == 1 ? "1 minute"
            : string.Create(CultureInfo.InvariantCulture, $"{minutes} minutes");
    }

    internal static string Tail(string? armId)
    {
        if (string.IsNullOrWhiteSpace(armId))
        {
            return "";
        }

        var trimmed = armId.TrimEnd('/');
        return trimmed[(trimmed.LastIndexOf('/') + 1)..];
    }
}
