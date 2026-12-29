using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Queries;
using Soar.Core.Validation;

namespace Soar.Core.Enrichment;

/// <summary>
/// Phishing data (DESIGN.md 7.1 steps 2, 3 and 5): copies and near copies still in mailboxes, their
/// authentication results, and who clicked. Advanced Hunting through Graph (ThreatHunting.Read.All).
/// </summary>
public sealed class EmailEnrichmentSource(IHuntingClient hunting, IThreatIntelLookup threatIntel, IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    /// <summary>
    /// Domains and hashes used to look for near copies. Every one of them is checked against threat intelligence; this only
    /// keeps a message full of links from matching half the client's mail.
    /// </summary>
    private const int MaxNearCopyKeys = 20;

    /// <summary>Messages in one click query, which keeps it to a sensible length. More are looked up in further queries.</summary>
    private const int ClickBatch = 200;

    public string Name => "email";
    public int Order => 50;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.RespondEmail && config.IsQuickWinEnabled(QuickWins.Phishing) && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) => incident.MailMessages.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var config = options.CurrentValue;
        var window = config.Phishing.CopySearchWindow;
        var ids = incident.MailMessages.Select(m => m.NetworkMessageId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var notes = new List<string>();

        // 1. URL domains, attachment hashes and sender addresses of the reported messages, plus URL entities on the incident.
        var artefacts = await hunting.QueryAsync(HuntingQueries.MessageArtefacts(ids, window), window, ct).ConfigureAwait(false);
        // Whatever a link points at is looked up: a bare IP address, or a name no domain should have, is no less of a link.
        var hosts = artefacts.Where(r => r.Str("Kind") == "domain").Select(r => r.Str("Value")).OfType<string>()
            .Concat(incident.Indicators.Where(i => i.Type == IndicatorType.Url)
                .Select(i => Uri.TryCreate(i.Value, UriKind.Absolute, out var uri) ? uri.Host : null).OfType<string>())
            .Select(h => h.Trim().Trim('[', ']', '.')).Where(h => h.Length > 0)
            // Allowlisted domains (SharePoint, the client's own) would pull unrelated mail in as near copies.
            .Where(d => !AllowlistGuard.IsAllowedDomain(d, config.Allowlist.Domains))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var domains = hosts.Where(EntityValidator.IsDomain);
        // Shared services (microsoft.com, sharepoint.com, aka.ms, ...) and empty/allowlisted files appear in
        // ordinary corporate mail; using them for near-copy matching lets a phish pull unrelated mail into the
        // copy cap and onto the approval card while crowding out real copies. Threat intel still checks them.
        var nearCopyDomains = domains.Where(d => !SharedServices.Covers(d));
        var hashes = artefacts.Where(r => r.Str("Kind") == "sha256").Select(r => r.Str("Value")).OfType<string>()
            .Where(EntityValidator.IsSha256).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var allowedHashes = (config.Allowlist.FileHashes ?? [])
            .Where(h => !string.IsNullOrWhiteSpace(h))
            .Select(h => h.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var nearCopyHashes = hashes.Where(h => !SharedServices.IsEmptyFile(h) && !allowedHashes.Contains(h));
        var senderIps = artefacts.Where(r => r.Str("Kind") == "ip").Select(r => r.Str("Value")).OfType<string>()
            .Where(EntityValidator.IsIpAddress).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // The whole address as well: threat intelligence often knows one page on a host that everybody uses, or that's on the
        // allowlist. It writes the same address with and without the last slash.
        var links = artefacts.Where(r => r.Str("Kind") == "url").Select(r => r.Str("Value")).OfType<string>()
            .Where(u => u.StartsWith("http", StringComparison.OrdinalIgnoreCase)).SelectMany(u => new[] { u, u.TrimEnd('/') });
        var notAllChecked = artefacts.Count > HuntingQueries.MaxArtefacts;
        if (notAllChecked)
        {
            notes.Add($"The reported mail has more than {HuntingQueries.MaxArtefacts} links and attachments, so they weren't all checked.");
        }

        var unlisted = artefacts.Where(r => r.Str("Kind") == "unlisted").Select(r => r.Str("Value")).OfType<string>().Distinct().Order(StringComparer.Ordinal).Reverse().ToList();
        if (unlisted.Count > 0)
        {
            notAllChecked = true;
            notes.Add($"Defender says the reported mail has {string.Join(" and ", unlisted)} but hasn't said what they all are, so they weren't all checked.");
        }

        var unread = artefacts.Count(r => !IsReadable(r.Str("Kind"), r.Str("Value")));
        if (unread > 0)
        {
            notAllChecked = true;
            notes.Add($"{unread} link(s), attachment(s) or sender address(es) of the reported mail couldn't be read, so they weren't checked.");
        }

        var pairs = incident.MailMessages.Where(m => m.Sender is not null && !string.IsNullOrWhiteSpace(m.Subject))
            .Select(m => (m.Sender!, m.Subject!)).Distinct().ToList();

        // 2. Copies (same message) and near copies (same sender and subject, URL domain or attachment hash).
        var maxCopies = Math.Max(1, config.Phishing.MaxCopies);
        var rows = await hunting.QueryAsync(
            HuntingQueries.EmailCopies(ids, pairs, [.. nearCopyDomains.Take(MaxNearCopyKeys)], [.. nearCopyHashes.Take(MaxNearCopyKeys)], window, maxCopies + 1), window, ct).ConfigureAwait(false);
        var copies = rows.Select(r => new EmailCopy(
                (r.Str("NetworkMessageId") ?? "").ToLowerInvariant(),
                r.Str("RecipientEmailAddress") ?? "",
                r.Str("SenderFromAddress"),
                r.Str("Subject"),
                SplitThreats(r.Str("ThreatTypes")),
                r.Str("LatestDeliveryLocation"),
                new EmailAuthResult(r.Str("Spf"), r.Str("Dkim"), r.Str("Dmarc"), r.Str("CompAuth")),
                r.Date("Timestamp"),
                string.Equals(r.Str("IsNearCopy"), "true", StringComparison.OrdinalIgnoreCase))
            {
                SameSenderAndSubject = string.Equals(r.Str("SameSenderAndSubject"), "true", StringComparison.OrdinalIgnoreCase),
            })
            .Where(c => EntityValidator.IsNetworkMessageId(c.NetworkMessageId) && EntityValidator.IsEmailAddress(c.Recipient))
            .ToList();
        var unreadCopies = rows.Count - copies.Count;
        if (unreadCopies > 0)
        {
            notes.Add($"{unreadCopies} email(s) had a recipient or message ID that couldn't be read, so they aren't covered. Look for them in Explorer.");
        }

        // Detect truncation from raw rows before filtering invalid entries so a dropped row can't hide a capped query.
        var truncated = rows.Count > maxCopies;
        if (truncated)
        {
            notes.Add($"More than {maxCopies} copies found; only the first {maxCopies} are listed.");
            copies = copies.Take(maxCopies).ToList();
        }

        // 3. Threat intel on the hosts the message links to, attachment hashes and sender addresses (DESIGN.md 7.1), which the
        // incident entities often don't carry. A failure here fails the source, so "clean" can't be claimed without it.
        List<string> toCheck = [.. senderIps.Concat(hosts).Concat(hashes).Concat(links).Distinct(StringComparer.OrdinalIgnoreCase)];
        IReadOnlySet<string> tiHits = toCheck.Count == 0
            ? new HashSet<string>()
            : await threatIntel.FindMatchesAsync(toCheck, ct).ConfigureAwait(false);

        // 4. Whose devices have had an attachment that was flagged (needs Defender for Endpoint Plan 2).
        // One Defender flagged without giving its hash still counts, though it can't be looked for.
        var allFlagged = artefacts.Where(r => r.Str("Kind") == "flagged").Select(r => r.Str("Value")).OfType<string>()
            .Concat(hashes.Where(tiHits.Contains)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var flagged = allFlagged.Where(EntityValidator.IsSha256).ToList();
        var opened = new List<AttachmentOpen>();
        var opensChecked = allFlagged.Count == 0;
        if (flagged.Count > 0 && config.Licences.DefenderForEndpointPlan >= 2)
        {
            try
            {
                var opens = await hunting.QueryAsync(HuntingQueries.AttachmentOpens(flagged, window), window, ct).ConfigureAwait(false);
                opened = [.. opens.Select(r => new AttachmentOpen(
                    EntityValidator.IsUpn(r.Str("Upn")) ? r.Str("Upn") : null, r.Str("DeviceName") ?? "an unnamed device", r.Date("Timestamp")))];
                opensChecked = flagged.Count == allFlagged.Count;
                if (opens.Count > HuntingQueries.MaxPeople)
                {
                    notes.Add($"More than {HuntingQueries.MaxPeople} people or devices had the flagged attachment, so not all of them are here. Look for the file in Advanced Hunting.");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The copies found so far, and who clicked, matter more than this. A flagged attachment is never clean anyway.
                notes.Add($"Who opened the flagged attachment couldn't be checked ({ex.GetType().Name}). Look for it on devices by hand.");
            }
        }
        else if (allFlagged.Count > 0 && config.Licences.DefenderForEndpointPlan < 2)
        {
            notes.Add("Who opened the flagged attachment wasn't checked: that needs Defender for Endpoint Plan 2.");
        }

        // 5. Who clicked (needs Defender for Office 365 Plan 2 for UrlClickEvents).
        var clicks = new List<UrlClick>();
        var clicksChecked = false;
        var unattributed = 0;
        var clicksTruncated = false;
        if (config.Licences.DefenderForOffice365Plan >= 2)
        {
            // Not the loose matches: a click on a link in somebody's ordinary mail isn't a click on this phish.
            var clickIds = ids.Concat(copies.Where(c => c.SharesVerdict).Select(c => c.NetworkMessageId)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var clickRows = new List<System.Text.Json.Nodes.JsonObject>();
            foreach (var batch in clickIds.Chunk(ClickBatch))
            {
                var rowsRead = await hunting.QueryAsync(HuntingQueries.UrlClicks(batch, window), window, ct).ConfigureAwait(false);
                clicksTruncated |= rowsRead.Count > HuntingQueries.MaxPeople;
                clickRows.AddRange(rowsRead);
            }

            clicks = [.. clickRows.Select(r => new UrlClick(
                    r.Str("AccountUpn") ?? "", r.Str("Url") ?? "", r.Str("ActionType") ?? "",
                    SplitThreats(r.Str("ThreatTypes")), r.Date("Timestamp") ?? DateTimeOffset.MinValue, r.Str("NetworkMessageId"))
                {
                    ClickedThrough = r.Str("ClickedThrough") == "yes",
                })
                .Where(c => EntityValidator.IsUpn(c.UserPrincipalName))];
            clicksChecked = true;
            if (clicksTruncated)
            {
                notes.Add($"There were more than {HuntingQueries.MaxPeople} clicks, so somebody who clicked may be missing here. Check UrlClickEvents.");
            }

            unattributed = clickRows.Count - clicks.Count;
            if (unattributed > 0)
            {
                notes.Add($"{unattributed} click(s) didn't say who clicked, so somebody may be missing here. Check UrlClickEvents.");
            }
        }
        else
        {
            notes.Add("Click follow-up skipped: UrlClickEvents needs Defender for Office 365 Plan 2.");
        }

        return incident.With(e => e with
        {
            Email = new EmailEnrichment { Copies = copies, Clicks = clicks, ClicksChecked = clicksChecked, UnattributedClicks = unattributed, ClicksTruncated = clicksTruncated, CopiesTruncated = truncated, UnreadCopies = unreadCopies, ArtefactsTruncated = notAllChecked, FlaggedAttachments = allFlagged.Count, OpensChecked = opensChecked, Opened = opened },
            ThreatIntelMatches = [.. e.ThreatIntelMatches.Concat(toCheck.Where(tiHits.Contains)).Distinct(StringComparer.OrdinalIgnoreCase)],
            Notes = [.. e.Notes, .. notes],
        });
    }

    private static bool IsReadable(string? kind, string? value) => !string.IsNullOrWhiteSpace(value) && kind switch
    {
        "domain" or "url" or "flagged" or "unlisted" => true,
        "sha256" => EntityValidator.IsSha256(value),
        "ip" => EntityValidator.IsIpAddress(value),
        _ => false,
    };

    internal static List<string> SplitThreats(string? value) =>
        string.IsNullOrWhiteSpace(value) ? [] : [.. value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}

/// <summary>
/// How many of an incident's accounts are looked up one by one. Reading is safe, so this is well above the cap on acting
/// (<see cref="FanOutOptions.MaxUsers"/>), and what's left out is always named: "nothing found" has to mean "looked".
/// </summary>
internal static class AccountLimit
{
    public const int Max = 50;

    public static IEnumerable<string> Note(IReadOnlyList<AccountEntity> accounts, string what)
    {
        if (accounts.Count > Max)
        {
            var rest = accounts.Skip(Max).Select(a => a.Upn ?? a.TargetId).ToList();
            yield return $"Only the first {Max} of {accounts.Count} accounts were checked for {what}. Not checked: "
                + string.Join(", ", rest.Take(10)) + (rest.Count > 10 ? $" and {rest.Count - 10} more" : "") + ".";
        }
    }
}

/// <summary>
/// Lists each account's inbox rules and flags suspicious ones (DESIGN.md 7.6). Graph MailboxSettings.Read
/// (ReadWrite covers it).
/// </summary>
public sealed class InboxRuleEnrichmentSource(IMailboxRuleClient rules, IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    /// <summary>Keywords typical of business email compromise rules hiding replies or payment talk.</summary>
    public static IReadOnlyList<string> BecKeywords { get; } =
    [
        "invoice", "payment", "wire", "transfer", "bank", "remittance", "payroll", "urgent", "hacked", "phish",
        "phishing", "spam", "fraud", "security", "password", "mfa", "helpdesk", "it support", "account", "ceo", "gift card",
    ];

    /// <summary>Mailboxes that fail before one has been read, after which the rest aren't tried. Each can take minutes to time out.</summary>
    private const int MaxFailures = 3;

    private static readonly string[] HidingFolders = ["archive", "junk email", "deleted items"];

    /// <summary>
    /// Folders every mailbox has and hardly anyone opens. People file mail in Archive; they don't file it here. "RSS" stays the
    /// same in most languages Outlook names its folders in ("RSS-Feeds", "Flux RSS").
    /// </summary>
    private static bool IsUnreadFolder(string? name) =>
        name is not null
        && (name.Trim().Equals("conversation history", StringComparison.OrdinalIgnoreCase)
            || name.Split([' ', '-', '_', '.']).Contains("rss", StringComparer.OrdinalIgnoreCase));

    public string Name => "inbox rules";
    public int Order => 60;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.RespondInboxRule && config.IsQuickWinEnabled(QuickWins.InboxRules) && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) => incident.Accounts.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var config = options.CurrentValue;
        var findings = new List<InboxRuleFinding>();
        var notRead = new List<string>();
        var read = 0;
        foreach (var account in incident.Accounts.Take(AccountLimit.Max))
        {
            try
            {
                await ReadAsync(account).ConfigureAwait(false);
                read++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException && (read > 0 || notRead.Count + 1 < Math.Min(MaxFailures, incident.Accounts.Count)))
            {
                // One mailbox Graph can't read mustn't hide what's in the others. When none can be, it's not about the
                // mailbox: this throws, and the source counts as not having run.
                notRead.Add(account.Upn ?? account.TargetId);
            }
        }

        var notes = AccountLimit.Note(incident.Accounts, "inbox rules").ToList();
        if (notRead.Count > 0)
        {
            notes.Add($"The inbox rules of {string.Join(", ", notRead.Take(10))}{(notRead.Count > 10 ? $" and {notRead.Count - 10} more" : "")} couldn't all be read, so look at them by hand. "
                + "Graph can't see a mailbox that's on-premises or has no Exchange Online licence.");
        }

        return incident.With(e => e with { InboxRules = findings, InboxRulesNotRead = notRead, Notes = [.. e.Notes, .. notes] });

        async Task ReadAsync(AccountEntity account)
        {
            var folders = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var rule in await rules.ListInboxRulesAsync(account.TargetId, ct).ConfigureAwait(false))
            {
                string? folder = null;
                if (rule.MoveToFolder is { } folderId && !folders.TryGetValue(folderId, out folder))
                {
                    folder = await rules.GetFolderNameAsync(account.TargetId, folderId, ct).ConfigureAwait(false);
                    folders[folderId] = folder;
                }

                findings.Add(Assess(account.TargetId, rule, folder, OwnDomain(account, incident), config.Allowlist.Domains));
            }
        }
    }

    /// <summary>Pure and testable: is this rule suspicious, and why.</summary>
    public static InboxRuleFinding Assess(string user, InboxRule rule, string? folderName, string? ownDomain, IReadOnlyCollection<string> allowedDomains)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var reasons = new List<string>();

        var external = rule.ForwardTo.Select(a => ("forwards", a))
            .Concat(rule.RedirectTo.Select(a => ("redirects", a)))
            .Concat(rule.ForwardAsAttachmentTo.Select(a => ("forwards as attachment", a)))
            .Where(x => IsExternal(x.a, ownDomain, allowedDomains))
            .ToList();
        reasons.AddRange(external.Select(x => $"{x.Item1} to external address {x.a}"));

        var keywords = rule.SubjectContains.Concat(rule.BodyContains).Concat(rule.BodyOrSubjectContains)
            .Where(k => !string.IsNullOrEmpty(k) && BecKeywords.Any(b => k.Contains(b, StringComparison.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var unread = IsUnreadFolder(folderName);
        // A folder Graph can't name can be a hidden one, so it isn't taken for a harmless one.
        var unnamed = rule.MoveToFolder is not null && folderName is null;
        var hides = rule.Delete || rule.PermanentDelete || unread || unnamed
            || (folderName is not null && HidingFolders.Contains(folderName.Trim(), StringComparer.OrdinalIgnoreCase));
        if (hides && keywords.Count > 0)
        {
            reasons.Add($"{(rule.Delete || rule.PermanentDelete ? "deletes" : $"moves to {folderName ?? "a folder that can't be named"}")} messages containing {string.Join(", ", keywords.Take(5))}");
        }

        if (hides && rule.MarkAsRead && rule.SubjectContains.Count + rule.BodyContains.Count + rule.BodyOrSubjectContains.Count + rule.SenderContains.Count + rule.FromAddresses.Count == 0)
        {
            reasons.Add("hides every incoming message");
        }

        // Somebody hiding a supplier's or the bank's replies picks them by sender, with no telling keyword.
        if (unread && reasons.Count == external.Count)
        {
            reasons.Add($"moves messages to {folderName}, where they're unlikely to be seen");
        }

        var senders = rule.FromAddresses.Concat(rule.SenderContains).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var summary = string.Join("; ", new[]
        {
            rule.ForwardTo.Count > 0 ? $"forward to {string.Join(", ", rule.ForwardTo)}" : null,
            rule.RedirectTo.Count > 0 ? $"redirect to {string.Join(", ", rule.RedirectTo)}" : null,
            rule.ForwardAsAttachmentTo.Count > 0 ? $"forward as attachment to {string.Join(", ", rule.ForwardAsAttachmentTo)}" : null,
            rule.Delete ? "delete" : null,
            rule.PermanentDelete ? "permanently delete" : null,
            folderName is not null ? $"move to {folderName}" : unnamed ? "move to a folder that can't be named" : null,
            rule.MarkAsRead ? "mark as read" : null,
            keywords.Count > 0 ? $"keywords {string.Join(", ", keywords.Take(5))}" : null,
            senders.Count > 0 ? $"mail from {string.Join(", ", senders.Take(5))}{(senders.Count > 5 ? $" and {senders.Count - 5} more" : "")}" : null,
        }.OfType<string>());

        return new InboxRuleFinding(user, rule.Id, rule.DisplayName, rule.IsEnabled, reasons.Count > 0, reasons, summary);
    }

    private static bool IsExternal(string? address, string? ownDomain, IReadOnlyCollection<string> allowed)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }

        var at = address.LastIndexOf('@');
        if (at < 0)
        {
            return true;
        }

        var domain = address[(at + 1)..].Trim().TrimEnd('.');
        if (ownDomain is not null && domain.Equals(ownDomain, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return !AllowlistGuard.IsAllowedDomain(domain, allowed);
    }

    private static string? OwnDomain(AccountEntity account, IncidentContext incident)
    {
        var upn = account.Upn
            ?? incident.Enrichment?.Users.FirstOrDefault(u => string.Equals(u.TargetId, account.TargetId, StringComparison.OrdinalIgnoreCase))?.UserPrincipalName;
        if (upn is null)
        {
            return null;
        }

        var at = upn.LastIndexOf('@');
        var domain = at >= 0 && at < upn.Length - 1 ? upn[(at + 1)..].Trim().TrimEnd('.') : null;
        return string.IsNullOrEmpty(domain) ? null : domain;
    }
}

/// <summary>
/// Delegated grants for the consented app, filtered to the incident's users (DESIGN.md 7.9).
/// Graph Application.Read.All and DelegatedPermissionGrant.ReadWrite.All.
/// </summary>
public sealed class OAuthGrantEnrichmentSource(IOAuthGrantClient grants, IUserDirectory directory, IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    /// <summary>Scopes that give an app access to mail, files or long-lived tokens. Prefix matches end with '.'.</summary>
    public static IReadOnlyList<string> HighRiskScopes { get; } =
    [
        "Mail.", "Files.", "Sites.", "MailboxSettings.", "Contacts.", "Calendars.", "Notes.", "Chat.", "ChannelMessage.",
        "Directory.", "User.ReadWrite", "Group.ReadWrite", "Application.ReadWrite", "AppRoleAssignment.", "RoleManagement.",
        "offline_access", "full_access_as_user", "EWS.AccessAsUser.All", "IMAP.AccessAsUser.All", "POP.AccessAsUser.All",
        "SMTP.Send", "Mail.Send", "user_impersonation",
    ];

    private const int MaxApplications = 5;

    public string Name => "oauth grants";
    public int Order => 70;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.RespondOAuthConsent && config.IsQuickWinEnabled(QuickWins.RiskyOAuthConsent) && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) => incident.Applications.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var config = options.CurrentValue;
        var notes = AccountLimit.Note(incident.Accounts, "app consents").ToList();
        var findings = new List<OAuthGrantFinding>();
        if (incident.Applications.Count > MaxApplications)
        {
            notes.Add($"Only the first {MaxApplications} of {incident.Applications.Count} apps were checked. Not checked: "
                + $"{string.Join(", ", incident.Applications.Skip(MaxApplications).Take(10).Select(a => a.Name ?? a.AppId))}.");
        }

        // Resolve incident accounts to object IDs; a grant is in scope only for these users.
        var users = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var account in incident.Accounts.Take(AccountLimit.Max))
        {
            var user = await directory.GetUserAsync(account.TargetId, ct).ConfigureAwait(false);
            if (user is not null)
            {
                users[user.Id] = user.UserPrincipalName;
            }
            else
            {
                notes.Add($"{account.Upn ?? account.TargetId} wasn't found in Entra ID, so their consents weren't checked.");
            }
        }

        foreach (var app in incident.Applications.Take(MaxApplications))
        {
            var sp = await grants.GetServicePrincipalByAppIdAsync(app.AppId, ct).ConfigureAwait(false);
            if (sp is null)
            {
                notes.Add($"App {app.AppId} has no service principal in this tenant.");
                continue;
            }

            foreach (var grant in await grants.ListGrantsForClientAsync(sp.Id, ct).ConfigureAwait(false))
            {
                var principal = grant.PrincipalId;
                var allPrincipals = string.Equals(grant.ConsentType, "AllPrincipals", StringComparison.OrdinalIgnoreCase);
                if (!allPrincipals && (principal is null || !users.ContainsKey(principal)))
                {
                    continue;
                }

                var scopes = (grant.Scope ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
                var risky = scopes.Where(IsHighRisk).ToList();
                findings.Add(new OAuthGrantFinding(grant.Id, sp.AppId, sp.DisplayName, sp.Publisher, sp.Id, grant.ResourceId,
                    grant.ConsentType, principal, principal is null ? null : users.GetValueOrDefault(principal), scopes, risky));
                if (allPrincipals)
                {
                    notes.Add($"{Cards.CardText.Name(sp.DisplayName ?? sp.AppId)} has tenant-wide admin consent. Revoking it affects every user; review it manually.");
                }
            }

            if (!sp.VerifiedPublisher)
            {
                notes.Add($"{Cards.CardText.Name(sp.DisplayName ?? sp.AppId)} has no verified publisher.");
            }
        }

        return incident.With(e => e with { OAuthGrants = findings, Notes = [.. e.Notes, .. notes] });
    }

    public static bool IsHighRisk(string? scope)
    {
        if (string.IsNullOrWhiteSpace(scope))
        {
            return false;
        }

        var trimmed = scope.Trim();
        return HighRiskScopes.Any(h => h.EndsWith('.')
            ? trimmed.StartsWith(h, StringComparison.OrdinalIgnoreCase)
            : trimmed.Equals(h, StringComparison.OrdinalIgnoreCase) || trimmed.StartsWith(h + ".", StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Runs the protected identity guard over the incident's accounts so noise reduction can refuse to close
/// incidents involving protected identities. Anything not cleared counts as protected (fail closed).
/// </summary>
public sealed class ProtectedAccountSource(ProtectedIdentityGuard guard, IOptionsMonitor<SoarOptions> options) : IEnrichmentSource
{
    public string Name => "protected identities";
    public int Order => 1;

    public bool AppliesTo(IncidentContext incident, string playbook, SoarOptions config) =>
        playbook == PlaybookTypes.Notify && config.IsQuickWinEnabled(QuickWins.NoiseReduction) && CanRun(incident, config);

    public bool CanRun(IncidentContext incident, SoarOptions config) => incident.Accounts.Count > 0;

    public async Task<IncidentContext> EnrichAsync(IncidentContext incident, CancellationToken ct)
    {
        var protectedAccounts = new List<string>();
        var max = Math.Max(1, options.CurrentValue.Enrichment.MaxEntities);
        // Every account past the cap counts as protected (unchecked), so noise reduction won't close the incident.
        protectedAccounts.AddRange(incident.Accounts.Skip(max).Select(a => $"{a.Upn ?? a.TargetId} (not checked: over {max} accounts)"));
        foreach (var account in incident.Accounts.Take(max))
        {
            var result = await guard.CheckAsync(account.TargetId, ct).ConfigureAwait(false);
            if (!result.Allowed)
            {
                protectedAccounts.Add($"{account.Upn ?? account.TargetId} ({result.Code})");
            }
        }

        return incident.With(e => e with { ProtectedAccounts = protectedAccounts });
    }
}
