using Soar.Core.Model;

namespace Soar.Core.Parsing;

/// <summary>
/// Defender for Office 365 can name a user only as the owner of a mailbox. In an alert about a phish that's a victim, and
/// signing out everyone who got one would be wrong. In an alert about what a mailbox does (it forwards, hides or sends mail) it's the
/// account that may be compromised, and without this the kit would find nobody to act on.
/// </summary>
public static class MailboxOwners
{
    private static readonly string[] AboutTheOwner =
        ["forwarding", "inbox rule", "inbox manipulation", "user restricted from sending", "email sending patterns", "email sending limit"];

    /// <summary>Counts the mailboxes' owners as accounts, when every one of these alerts is about the owner.</summary>
    public static IncidentContext AddTo(IncidentContext incident, IReadOnlyCollection<IncidentAlert> about)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(about);
        return incident.Mailboxes.Count > 0 && about.Count > 0 && about.All(a => AboutTheOwner.Any(a.NameContains))
            ? incident with { Accounts = SentinelIncidentParser.MergeAccounts([.. incident.Accounts, .. incident.Mailboxes]) }
            : incident;
    }
}
