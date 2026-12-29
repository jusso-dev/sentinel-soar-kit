using System.Globalization;
using Microsoft.Extensions.Options;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Indicators;
using Soar.Core.Actions.Mailbox;
using Soar.Core.Cards;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Decisions;

/// <summary>One planned action against one target.</summary>
/// <param name="ModeCap">The playbook's own mode, when stricter than the client's. The action pipeline applies it.</param>
/// <param name="Undo">Set when the step undoes an earlier action instead of running one.</param>
public sealed record PlannedStep(
    string ActionName,
    TargetKind TargetKind,
    string TargetId,
    ActionMode Mode,
    string Reason,
    IReadOnlyDictionary<string, string>? Parameters = null,
    SoarMode? ModeCap = null,
    ActionRecord? Undo = null)
{
    /// <summary>Set when the guards refused the step while it was planned, so it isn't run and nobody is asked about it.</summary>
    public GuardResult? Refused { get; init; }

    /// <summary>
    /// For an undo step: the names of the other incidents its card told the approver about. Null in runs from before this was
    /// kept.
    /// </summary>
    public IReadOnlyList<string>? Acknowledged { get; init; }

    /// <summary>What an approver must not miss about this step. A card gives it a line of its own, so it's never cut off.</summary>
    public string? Warning { get; init; }

    /// <summary>For cards and comments: the action name, or "undo" and the action name.</summary>
    public string Describe() => Undo is null ? ActionName : $"undo {ActionName}";
}

public sealed record ResponsePlan(
    string Playbook,
    IReadOnlyList<PlannedStep> Steps,
    IReadOnlyList<string> Notes)
{
    /// <summary>Labels to add whatever the step outcomes (for example <c>soar-duplicate</c>, <c>soar-clean</c>).</summary>
    public IReadOnlyList<string> Labels { get; init; } = [];

    /// <summary>
    /// A JSON playbook whose conditions were all checked and none applied. It writes no comment: several broad
    /// playbooks would otherwise bury every incident in "no actions".
    /// </summary>
    public bool Quiet { get; init; }

    public IEnumerable<PlannedStep> AutoSteps => Steps.Where(s => s.Mode == ActionMode.Auto);
    public IEnumerable<PlannedStep> ApprovalSteps => Steps.Where(s => s.Mode == ActionMode.RequiresApproval);
}

/// <summary>
/// Decides what to do for an incident: which actions, against which targets, and whether each runs
/// automatically, waits for approval, or is a notification (DESIGN.md sections 6 and 7). Pure and
/// synchronous so every rule can be tested against fixture incidents. "Now" is the enrichment time, so the
/// same enriched incident always gives the same plan. Automation rule conditions are deliberately loose;
/// this is where the real decision lives.
/// </summary>
public sealed class DecisionEngine(IOptionsMonitor<SoarOptions> options)
{
    /// <summary><c>ThreatTypes</c> values that count as a malicious Defender verdict (DESIGN.md 7.1).</summary>
    public static IReadOnlySet<string> MaliciousThreats { get; } =
        new HashSet<string>(["Phish", "Malware", "HighConfPhish", "High confidence phish"], StringComparer.OrdinalIgnoreCase);

    public ResponsePlan Plan(IncidentContext incident, string playbook)
    {
        ArgumentNullException.ThrowIfNull(incident);
        if (!PlaybookTypes.IsKnown(playbook))
        {
            throw new ArgumentException($"Unknown playbook type '{playbook}'.", nameof(playbook));
        }

        var config = options.CurrentValue;
        var ctx = new PlanContext(incident, config);

        if (QuickWins.ForPlaybook(playbook) is { } quickWin && !config.IsQuickWinEnabled(quickWin))
        {
            ctx.Notes.Add($"Quick win {quickWin} is switched off for this client, so no actions.");
            return ctx.ToPlan(playbook, []);
        }

        var steps = playbook switch
        {
            PlaybookTypes.RespondUser => PlanUser(ctx),
            PlaybookTypes.RespondDevice => PlanDevice(ctx),
            PlaybookTypes.RespondIoc => PlanIndicators(ctx),
            PlaybookTypes.RespondEmail => PlanEmail(ctx),
            PlaybookTypes.RespondInboxRule => PlanInboxRules(ctx),
            PlaybookTypes.RespondOAuthConsent => PlanOAuthConsent(ctx),
            _ => PlanNotify(ctx),
        };

        return ctx.ToPlan(playbook, ApplyFanOutCap(steps, ctx.Notes, config.FanOut));
    }

    private sealed class PlanContext(IncidentContext incident, SoarOptions config)
    {
        public IncidentContext Incident { get; } = incident;
        public SoarOptions Config { get; } = config;
        public List<string> Notes { get; } = [.. incident.Enrichment?.Notes ?? []];
        public List<string> Labels { get; } = [];
        public DateTimeOffset Now => Incident.Enrichment?.EnrichedAt ?? DateTimeOffset.UtcNow;

        public ResponsePlan ToPlan(string playbook, List<PlannedStep> steps) =>
            new(playbook, steps, [.. Notes.Distinct(StringComparer.Ordinal)]) { Labels = [.. Labels.Distinct(StringComparer.Ordinal)] };
    }

    // 6.2 and 7.5: revoke sessions (auto), confirm compromised (auto for High, approval otherwise),
    // disable account (approval, High only).
    private static List<PlannedStep> PlanUser(PlanContext ctx)
    {
        var incident = ctx.Incident;
        if (incident.Accounts.Count == 0)
        {
            ctx.Notes.Add("No valid account entities, so no user actions.");
            return [];
        }

        var high = incident.Severity == IncidentSeverity.High;
        // The incident's severity is its worst alert's. When this run is about other alerts, a Low one mustn't be acted on
        // as if it were High because somebody else's ransomware is on the same incident.
        var alertHigh = high && incident.Focus is null or { Severity: null or IncidentSeverity.High };
        var steps = new List<PlannedStep>();
        foreach (var account in incident.Accounts)
        {
            var target = account.TargetId;
            steps.Add(new(ActionNames.RevokeSessions, TargetKind.User, target, ActionMode.Auto, $"Identity alert: {incident.Title}"));
            if (ctx.Config.Licences.EntraIdP2)
            {
                steps.Add(new(ActionNames.ConfirmCompromised, TargetKind.User, target,
                    high && alertHigh ? ActionMode.Auto : ActionMode.RequiresApproval,
                    !high ? "Identity incident below High severity" : alertHigh ? "High severity identity incident" : "The incident is High severity, but not because of this alert"));
            }

            if (high)
            {
                steps.Add(new(ActionNames.DisableUser, TargetKind.User, target, ActionMode.RequiresApproval, "High severity identity incident"));
            }
        }

        if (!ctx.Config.Licences.EntraIdP2)
        {
            ctx.Notes.Add("Confirm compromised skipped: needs Entra ID P2.");
        }

        return steps;
    }

    // 6.3 and 7.4: Medium or above. Scan and collect (auto), isolate (approval).
    private static List<PlannedStep> PlanDevice(PlanContext ctx)
    {
        var incident = ctx.Incident;
        if (incident.Severity < IncidentSeverity.Medium)
        {
            ctx.Notes.Add($"Severity {incident.Severity} is below Medium, so no device actions.");
            return [];
        }

        if (ctx.Config.Licences.DefenderForEndpointPlan < 1)
        {
            ctx.Notes.Add("Device actions skipped: needs Defender for Endpoint.");
            return PlanIndicators(ctx, onlyFileHashes: true);
        }

        var steps = new List<PlannedStep>();
        foreach (var host in incident.Hosts)
        {
            if (string.IsNullOrWhiteSpace(host.MachineId))
            {
                ctx.Notes.Add($"Host {host.HostName ?? "unknown"} has no Defender machine ID, so no device actions.");
                continue;
            }

            steps.Add(new(ActionNames.RunAvScan, TargetKind.Device, host.MachineId, ActionMode.Auto, "Device alert: quick scan"));
            steps.Add(new(ActionNames.CollectPackage, TargetKind.Device, host.MachineId, ActionMode.Auto, "Device alert: collect evidence"));
            steps.Add(new(ActionNames.IsolateDevice, TargetKind.Device, host.MachineId, ActionMode.RequiresApproval, $"Device alert: {incident.Title}"));
        }

        if (incident.Hosts.Count == 0)
        {
            ctx.Notes.Add("No host entities, so no device actions.");
        }

        // 7.4: malicious hashes from the alert can be blocked as indicators automatically.
        steps.AddRange(PlanIndicators(ctx, onlyFileHashes: true));
        return steps;
    }

    // 6.4: only indicators with a TI match. Hashes and URLs auto, IPs and domains approval.
    private static List<PlannedStep> PlanIndicators(PlanContext ctx, bool onlyFileHashes = false)
    {
        if (ctx.Config.Licences.DefenderForEndpointPlan < 1)
        {
            if (ctx.Incident.Indicators.Any(i => !onlyFileHashes || i.Type is IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5))
            {
                ctx.Notes.Add("Indicator blocking skipped: needs Defender for Endpoint.");
            }

            return [];
        }

        var steps = new List<PlannedStep>();
        foreach (var indicator in ctx.Incident.Indicators)
        {
            var isFile = indicator.Type is IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5;
            if (onlyFileHashes && !isFile)
            {
                continue;
            }

            if (!indicator.ThreatIntelMatch)
            {
                ctx.Notes.Add($"{indicator.Type} {indicator.Value} has no threat intel match, so it isn't blocked.");
                continue;
            }

            steps.Add(new(ActionNames.BlockIndicator, TargetKind.Indicator, indicator.Value,
                BlockIndicatorAction.DefaultModeFor(indicator.Type), "Threat intel match",
                new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = indicator.Type.ToString() }));
        }

        return steps;
    }

    // 7.1: copies, verdict, clean close, soft delete, click follow-up, manual sender block.
    private static List<PlannedStep> PlanEmail(PlanContext ctx)
    {
        var incident = ctx.Incident;
        if (incident.MailMessages.Count == 0)
        {
            ctx.Notes.Add("No valid mail message entities, so no email actions.");
            return [];
        }

        var email = incident.Enrichment?.Email;
        var reportedIds = incident.MailMessages.Select(m => m.NetworkMessageId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var copies = email?.Copies ?? [];

        var covered = EmailVerdict.Covers(incident);
        var malicious = covered.Count > 0;
        var tiMatch = incident.Indicators.Any(i => i.ThreatIntelMatch) || (incident.Enrichment?.ThreatIntelMatches.Count ?? 0) > 0;
        var reportedCopies = copies.Where(c => reportedIds.Contains(c.NetworkMessageId)).ToList();
        var authPassed = reportedIds.Count > 0
            && reportedIds.All(id => reportedCopies.Any(c => c.NetworkMessageId.Equals(id, StringComparison.OrdinalIgnoreCase)))
            && reportedCopies.All(c => c.Authentication?.Passed == true);
        var flaggedClicks = email?.Clicks.Where(c => c.Threats.Count > 0 || malicious).ToList() ?? [];
        var clicksKnownClean = email is { ClicksComplete: true } && flaggedClicks.Count == 0;
        // "Clean" must be evidence, not missing data (C19): no TI match only counts if the lookup ran.
        var tiChecked = incident.Enrichment?.Sources.Contains("threat intel") == true;
        if (!tiChecked)
        {
            ctx.Notes.Add("Threat intel lookup didn't run, so the report can't be called clean.");
        }

        if (email is null)
        {
            ctx.Notes.Add("Copy search and click follow-up didn't run, so only the reported messages are covered.");
        }

        // Clean: no malicious verdict, no TI match, authentication passed on every reported message, no flagged clicks, and copy search wasn't truncated.
        if (!malicious && !tiMatch && tiChecked && authPassed && clicksKnownClean && email is { CopiesTruncated: false, UnreadCopies: 0, ArtefactsTruncated: false, FlaggedAttachments: 0 })
        {
            ctx.Labels.Add(IncidentLabels.Clean);
            ctx.Notes.Add("Clean: no malicious Defender verdict, no threat intel match, authentication passed, no flagged clicks."
                + (ctx.Config.Phishing.CloseClean ? "" : " That isn't proof: a phish from a new domain can pass all of it. Look at the message before closing this."));
            return ctx.Config.Phishing.CloseClean
                ? [CloseStep(incident, IncidentClassification.FalsePositive, "Phishing report checked and clean.")]
                : [];
        }

        var steps = new List<PlannedStep>();

        // Soft delete every copy still in a mailbox. Copies of a malicious campaign inherit the verdict; mail that only
        // shares a link domain or an attachment with it doesn't, so a person decides.
        var validCopies = copies.Where(c => EntityValidator.IsNetworkMessageId(c.NetworkMessageId) && EntityValidator.IsEmailAddress(c.Recipient));
        var byMessage = incident.MailMessages.Select(m => (m.NetworkMessageId, m.Recipient, Near: false, Shares: true))
            .Concat(validCopies.Select(c => (c.NetworkMessageId, c.Recipient, Near: c.IsNearCopy, Shares: c.SharesVerdict)))
            .GroupBy(x => x.NetworkMessageId, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var totalRecipients = byMessage.Sum(g => g.Select(x => x.Recipient).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        var maxCopies = Math.Max(0, ctx.Config.Phishing.MaxCopies);
        var overCap = totalRecipients > maxCopies || email is { CopiesTruncated: true };
        if (overCap)
        {
            ctx.Notes.Add(email is { CopiesTruncated: true }
                ? string.Create(CultureInfo.InvariantCulture, $"More than {maxCopies} copies, so the soft delete needs approval.")
                : string.Create(CultureInfo.InvariantCulture, $"{totalRecipients} mailboxes is over the cap of {maxCopies}, so the soft delete needs approval."));
        }

        foreach (var group in byMessage)
        {
            var near = group.All(x => x.Near);
            var shares = group.Any(x => x.Shares);
            var judged = covered.Contains(group.Key);
            var reason = !shares ? "Only shares a link domain or an attachment with the reported message"
                : (judged ? "Defender verdict malicious" : malicious ? "Suspicious: Defender's malicious verdict is on another message of this incident" : tiMatch ? "Suspicious: threat intel match" : "Suspicious: no malicious Defender verdict")
                + (near ? " (near copy)" : "");
            steps.AddRange(SoftDeleteEmailAction.ByFolder(group.Key, group.Select(x => x.Recipient), copies).Select(parameters =>
                new PlannedStep(ActionNames.SoftDeleteEmail, TargetKind.Email, group.Key.ToLowerInvariant(),
                    judged && !overCap ? ActionMode.Auto : ActionMode.RequiresApproval, reason, parameters)));
        }

        // Users who reached a flagged URL: one approval each for revoke, confirm and (optionally) password change.
        var flaggedReached = email?.Clicks.Where(c => c.Reached && (malicious || tiMatch || c.Threats.Count > 0)).ToList() ?? [];
        var clickers = flaggedReached
            .Select(c => c.UserPrincipalName)
            .Where(EntityValidator.IsUpn)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var invalidClickers = flaggedReached.Count(c => !EntityValidator.IsUpn(c.UserPrincipalName));
        // The same for whoever opened an attachment that was flagged. Somebody who did both is asked about once.
        var openers = (email?.Opened ?? []).Select(o => o.UserPrincipalName).Where(EntityValidator.IsUpn).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var (upn, reason) in clickers.Select(u => (u, openers.Contains(u, StringComparer.OrdinalIgnoreCase)
                    ? "Clicked a link in a phishing message and opened its attachment" : "Clicked a link in a phishing message"))
            .Concat(openers.Except(clickers, StringComparer.OrdinalIgnoreCase).Select(u => (u, "Opened a flagged attachment"))))
        {
            steps.Add(new(ActionNames.RevokeSessions, TargetKind.User, upn, ActionMode.RequiresApproval, reason));
            if (ctx.Config.Licences.EntraIdP2)
            {
                steps.Add(new(ActionNames.ConfirmCompromised, TargetKind.User, upn, ActionMode.RequiresApproval, reason));
            }

            if (ctx.Config.Phishing.ForcePasswordChangeWithoutRiskPolicy)
            {
                steps.Add(new(ActionNames.ForcePasswordChange, TargetKind.User, upn, ActionMode.RequiresApproval, reason));
            }
        }

        if (email is { Opened.Count: > 0 })
        {
            // The account steps don't clean a device. That's the device playbook's job, once Defender raises an alert there.
            var devices = email.Opened.Select(o => o.UserPrincipalName is null ? $"{o.DeviceName} (user not known)" : o.DeviceName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            ctx.Notes.Add(string.Create(CultureInfo.InvariantCulture, $"A flagged attachment is or was on {devices.Count} device(s): {string.Join(", ", devices.Take(10))}{(devices.Count > 10 ? ", …" : "")}. Check them, and isolate if it ran."));
        }

        if (clickers.Count > 0)
        {
            ctx.Notes.Add(string.Create(CultureInfo.InvariantCulture, $"{clickers.Count} user(s) reached a flagged URL. If they entered credentials, check their recent sign-ins and inbox rules (quick win 7.6)."));
        }

        if (invalidClickers > 0)
        {
            ctx.Notes.Add(string.Create(CultureInfo.InvariantCulture, $"{invalidClickers} URL click(s) had an invalid user UPN and were skipped."));
        }
        else if (clickers.Count == 0 && email is { ClicksComplete: true })
        {
            ctx.Notes.Add("Nobody reached a URL from these messages.");
        }

        var senders = incident.MailMessages.Select(m => m.Sender).Concat(copies.Where(c => c.SharesVerdict).Select(c => c.Sender))
            .Where(EntityValidator.IsEmailAddress).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(5).ToList();
        if (senders.Count > 0)
        {
            // Decision D2: sender blocking is manual in v1.
            ctx.Notes.Add("Block the sender manually in the Tenant Allow/Block List: "
                + string.Join("; ", senders.Select(s => $"New-TenantAllowBlockListItems -ListType Sender -Block -Entries {SoarCards.PowerShellQuote(s)}")));
        }

        return steps;
    }

    // 7.6: delete suspicious inbox rules on approval. Mailbox forwarding stays manual.
    private static List<PlannedStep> PlanInboxRules(PlanContext ctx)
    {
        var incident = ctx.Incident;
        if (incident.Accounts.Count == 0)
        {
            ctx.Notes.Add("No valid account entities, so no inbox rule actions.");
            return [];
        }

        var findings = incident.Enrichment?.InboxRules ?? [];
        var steps = findings.Where(f => f.Suspicious)
            .Select(f => new PlannedStep(ActionNames.DeleteInboxRule, TargetKind.User, f.UserTarget, ActionMode.RequiresApproval,
                $"Suspicious inbox rule \"{CardText.Name(f.DisplayName)}\": {string.Join("; ", f.Reasons)}",
                new Dictionary<string, string>
                {
                    [DeleteInboxRuleAction.RuleIdParameter] = f.RuleId,
                    ["summary"] = f.Summary,
                }))
            .ToList();

        if (steps.Count == 0)
        {
            ctx.Notes.Add(incident.Enrichment?.Sources.Contains("inbox rules") == true
                ? incident.Accounts.Count > Enrichment.AccountLimit.Max || incident.Enrichment.InboxRulesNotRead.Count > 0 ? "No suspicious inbox rules found in the mailboxes that were checked." : "No suspicious inbox rules found."
                : "Inbox rules couldn't be listed, so nothing was checked. If the mailbox is on-premises, check it there.");
        }

        foreach (var account in incident.Accounts)
        {
            var upn = account.Upn
                ?? incident.Enrichment?.Users.FirstOrDefault(u => string.Equals(u.TargetId, account.TargetId, StringComparison.OrdinalIgnoreCase))?.UserPrincipalName;
            if (!EntityValidator.IsUpn(upn))
            {
                continue;
            }

            ctx.Notes.Add($"Mailbox-level forwarding isn't visible to Graph. Check and clear it in Exchange Online PowerShell: "
                + $"Get-Mailbox -Identity {SoarCards.PowerShellQuote(upn!)} | Format-List ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward; "
                + $"Set-Mailbox -Identity {SoarCards.PowerShellQuote(upn!)} -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false");
        }

        return steps;
    }

    // 7.9: revoke the affected users' delegated grants that carry high-risk scopes, and their sessions.
    private static List<PlannedStep> PlanOAuthConsent(PlanContext ctx)
    {
        var incident = ctx.Incident;
        if (incident.Applications.Count == 0)
        {
            ctx.Notes.Add("No application entity, so no consent actions.");
            return [];
        }

        var steps = new List<PlannedStep>();
        var users = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var grant in incident.Enrichment?.OAuthGrants ?? [])
        {
            if (string.IsNullOrWhiteSpace(grant.PrincipalId) || string.IsNullOrWhiteSpace(grant.GrantId))
            {
                continue;
            }

            if (grant.HighRiskScopes.Count == 0)
            {
                ctx.Notes.Add($"{CardText.Name(grant.AppName ?? grant.AppId)} grant for {grant.PrincipalUpn ?? grant.PrincipalId} has no high-risk scopes, so it isn't revoked.");
                continue;
            }

            steps.Add(new(ActionNames.RevokeOAuthGrant, TargetKind.Grant, grant.GrantId, ActionMode.RequiresApproval,
                $"Consent to {CardText.Name(grant.AppName ?? grant.AppId)} with high-risk scopes",
                new Dictionary<string, string>
                {
                    [RevokeOAuthGrantAction.PrincipalIdParameter] = grant.PrincipalId,
                    [RevokeOAuthGrantAction.ClientIdParameter] = grant.ClientServicePrincipalId,
                    [RevokeOAuthGrantAction.ResourceIdParameter] = grant.ResourceId,
                    [RevokeOAuthGrantAction.ScopeParameter] = string.Join(' ', grant.Scopes),
                    ["summary"] = $"{grant.PrincipalUpn ?? grant.PrincipalId}: {string.Join(' ', grant.HighRiskScopes)}",
                }));
            users.Add(grant.PrincipalId);
        }

        // Existing tokens outlive the grant, so pair with session revocation.
        steps.AddRange(users.Order(StringComparer.OrdinalIgnoreCase).Select(u =>
            new PlannedStep(ActionNames.RevokeSessions, TargetKind.User, u, ActionMode.RequiresApproval, "Tokens issued to the consented app stay valid until revoked")));

        if (steps.Count == 0 && incident.Enrichment?.Sources.Contains("oauth grants") != true)
        {
            ctx.Notes.Add("Grants couldn't be listed, so nothing was checked.");
        }

        ctx.Notes.Add("Disabling the app's service principal is left manual.");
        return steps;
    }

    // notify: 7.10 noise reduction, then 7.7/7.8 priority cards, then 7.3 severity cards.
    private static List<PlannedStep> PlanNotify(PlanContext ctx)
    {
        var incident = ctx.Incident;
        var config = ctx.Config;
        var steps = new List<PlannedStep>();
        var priorityLabel = incident.Labels.Contains(IncidentLabels.BreakGlass, StringComparer.OrdinalIgnoreCase)
            || incident.Labels.Contains(IncidentLabels.PrivilegedRole, StringComparer.OrdinalIgnoreCase);

        var alreadyTold = false;
        if (config.IsQuickWinEnabled(QuickWins.NoiseReduction) && !priorityLabel)
        {
            if (PlanKnownBenign(ctx) is { } close)
            {
                // Closed as benign: no card.
                return [close];
            }

            alreadyTold = MarkDuplicate(ctx);
        }

        var priority = incident.Labels.Contains(IncidentLabels.BreakGlass, StringComparer.OrdinalIgnoreCase) && config.IsQuickWinEnabled(QuickWins.BreakGlassPage)
            ? NotifyKind.BreakGlass
            : incident.Labels.Contains(IncidentLabels.PrivilegedRole, StringComparer.OrdinalIgnoreCase) && config.IsQuickWinEnabled(QuickWins.PrivilegedRoleOutsidePim)
                ? NotifyKind.PrivilegedRole
                : (NotifyKind?)null;

        if (priority is { } kind)
        {
            steps.Add(NotifyStep(incident, kind, priority: true, "Priority alert: notify only, no action on the account", ctx.Notes));
            return steps;
        }

        if (alreadyTold)
        {
            return steps;
        }

        if (!config.IsQuickWinEnabled(QuickWins.SeverityNotify))
        {
            ctx.Notes.Add("Quick win severityNotify is switched off, so no Teams card.");
            return steps;
        }

        switch (incident.Severity)
        {
            case IncidentSeverity.High:
                steps.Add(NotifyStep(incident, NotifyKind.Severity, priority: false, "High severity incident", ctx.Notes));
                break;
            case IncidentSeverity.Medium when config.BusinessHours.IsWithin(ctx.Now):
                steps.Add(NotifyStep(incident, NotifyKind.Severity, priority: false, "Medium severity incident in business hours", ctx.Notes));
                break;
            case IncidentSeverity.Medium:
                ctx.Notes.Add("Medium severity outside business hours, so no Teams card.");
                break;
            default:
                ctx.Notes.Add($"{incident.Severity} severity, so no Teams card.");
                break;
        }

        return steps;
    }

    private static PlannedStep? PlanKnownBenign(PlanContext ctx)
    {
        var incident = ctx.Incident;
        var config = ctx.Config.NoiseReduction;
        var rule = config.KnownBenign.FirstOrDefault(r => r.Explains(incident));
        if (rule is null)
        {
            return null;
        }

        var name = $"known-benign rule \"{rule.Name}\" (owner {rule.Owner})";
        if (rule.IsExpired(ctx.Now))
        {
            ctx.Notes.Add(rule.ReviewBy is { } r
                ? $"Matches {name}, but the rule expired on {r:yyyy-MM-dd}. Not closing until it's reviewed."
                : $"Matches {name}, but the rule has no review date. Not closing.");
            return null;
        }

        var protectedAccounts = incident.Enrichment?.ProtectedAccounts ?? [];
        var accountsChecked = incident.Accounts.Count == 0 || incident.Enrichment?.Sources.Contains("protected identities") == true;
        if (protectedAccounts.Count > 0 || !accountsChecked)
        {
            ctx.Notes.Add($"Matches {name}, but involves a protected identity or the check couldn't complete"
                + (protectedAccounts.Count > 0 ? $" ({string.Join(", ", protectedAccounts)})" : "") + ". Never auto-closed.");
            return null;
        }

        if (rule.IsInDryRun(ctx.Now, config.DefaultDryRunPeriod))
        {
            ctx.Labels.Add(IncidentLabels.WouldClose);
            ctx.Notes.Add($"Would have closed as BenignPositive: matches {name}. The rule is still in its DryRun period.");
            return null;
        }

        return CloseStep(incident, IncidentClassification.BenignPositive, $"Matches {name}.");
    }

    /// <summary>
    /// Labels a repeat of an earlier incident. True when somebody was told about that one, so they needn't be told again: a
    /// Medium one in the night got no card, and leaving out the next one too would mean nobody ever hears of either.
    /// </summary>
    private static bool MarkDuplicate(PlanContext ctx)
    {
        var window = ctx.Config.NoiseReduction.DuplicateWindow;
        if (window <= TimeSpan.Zero)
        {
            return false;
        }

        // Compare with this incident's own creation time, so two incidents in a burst can't each call the other
        // the original. Equal times fall back to the lower incident number, then the incident name (GUID).
        var self = ctx.Incident.CreatedTime ?? ctx.Now;
        var cutoff = window >= self - DateTimeOffset.MinValue ? DateTimeOffset.MinValue : self - window;
        var selfNumber = ctx.Incident.IncidentNumber ?? int.MaxValue;
        var selfName = SoarCards.Tail(ctx.Incident.IncidentArmId);

        bool PrecedesSelf(RelatedIncident r)
        {
            if (r.CreatedTime < self)
            {
                return true;
            }

            if (r.CreatedTime > self)
            {
                return false;
            }

            var otherNumber = r.IncidentNumber ?? int.MaxValue;
            if (otherNumber != selfNumber)
            {
                return otherNumber < selfNumber;
            }

            return !string.IsNullOrEmpty(r.IncidentName)
                && !string.IsNullOrEmpty(selfName)
                && StringComparer.OrdinalIgnoreCase.Compare(r.IncidentName, selfName) < 0;
        }

        bool HadCard(RelatedIncident r) =>
            Enum.TryParse<IncidentSeverity>(r.Severity, ignoreCase: true, out var severity)
            && severity >= ctx.Incident.Severity
            && (severity == IncidentSeverity.High || (severity == IncidentSeverity.Medium && ctx.Config.BusinessHours.IsWithin(r.CreatedTime)));

        var earlier = (ctx.Incident.Enrichment?.RelatedIncidents ?? [])
            .Where(r => r.SameAlerts
                && (r.SharedEntities?.Count ?? 0) > 0
                && !(selfName.Length > 0 && string.Equals(r.IncidentName, selfName, StringComparison.OrdinalIgnoreCase))
                && r.CreatedTime >= cutoff
                && PrecedesSelf(r))
            .OrderBy(r => r.CreatedTime)
            .ThenBy(r => r.IncidentNumber ?? int.MaxValue)
            .ThenBy(r => r.IncidentName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (earlier.Count == 0)
        {
            return false;
        }

        var (original, told) = (earlier[0], earlier.Any(HadCard));

        ctx.Labels.Add(IncidentLabels.Duplicate);
        ctx.Notes.Add($"Likely duplicate of incident #{original.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? original.IncidentName} "
            + string.Create(CultureInfo.InvariantCulture, $"(same alerts and entity {original.SharedEntities![0]}, {original.CreatedTime:yyyy-MM-dd HH:mm} UTC)")
            + (original.IncidentUrl is null ? "" : $": {original.IncidentUrl}")
            + (told ? ". No Teams card." : ". That one got no Teams card, or was less severe, so this one is treated as new."));
        return told;
    }

    private static PlannedStep CloseStep(IncidentContext incident, IncidentClassification classification, string comment) =>
        new(ActionNames.CloseIncident, TargetKind.Incident, incident.IncidentArmId, ActionMode.Auto, comment,
            new Dictionary<string, string>
            {
                [CloseIncidentAction.ClassificationParameter] = classification.ToString(),
                [CloseIncidentAction.CommentParameter] = comment,
            });

    private static PlannedStep NotifyStep(IncidentContext incident, NotifyKind kind, bool priority, string reason, IEnumerable<string> notes) =>
        new(ActionNames.NotifyTeams, TargetKind.Incident, incident.IncidentArmId, ActionMode.Notify, reason,
            new Dictionary<string, string>
            {
                [NotifyTeamsAction.KindParameter] = kind.ToString(),
                [NotifyTeamsAction.PriorityParameter] = priority ? "true" : "false",
                [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(notes),
            });

    internal static List<PlannedStep> ApplyFanOutCap(List<PlannedStep> steps, List<string> notes, FanOutOptions caps)
    {
        var result = steps;
        foreach (var (kind, cap) in new[]
        {
            (TargetKind.User, Math.Max(0, caps.MaxUsers)),
            (TargetKind.Device, Math.Max(0, caps.MaxDevices)),
            (TargetKind.Indicator, Math.Max(0, caps.MaxIndicators)),
        })
        {
            var targets = result.Where(s => s.TargetKind == kind).Select(s => s.TargetId).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (targets > cap)
            {
                notes.Add(string.Create(CultureInfo.InvariantCulture, $"{targets} {kind} targets is over the cap of {cap}, so every {kind} action needs approval."));
                result = [.. result.Select(s => s.TargetKind == kind && s.Mode == ActionMode.Auto ? s with { Mode = ActionMode.RequiresApproval } : s)];
            }
        }

        return result;
    }
}
