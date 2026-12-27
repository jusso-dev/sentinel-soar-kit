using Soar.Core.Model;

namespace Soar.Core.Decisions;

/// <summary>
/// Which messages Defender's malicious verdict covers, so that deleting them needs no approval (DESIGN.md 7.1). Shared by the
/// built-in phishing playbook and JSON playbooks.
/// </summary>
public static class EmailVerdict
{
    /// <summary>
    /// The network message IDs of each reported message judged malicious, and its copies. Defender can put unrelated alerts on one
    /// incident, so a phish on it says nothing about somebody's ordinary mail that was reported as well. That mail is only
    /// covered when it was judged malicious too, or has the phish's sender and subject. Empty when no reported message was.
    /// </summary>
    public static IReadOnlySet<string> Covers(IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var copies = incident.Enrichment?.Email?.Copies ?? [];
        var messages = incident.MailMessages.Select(m => (Id: m.NetworkMessageId, m.Threats, Campaign: Campaign(m.Sender, m.Subject)))
            .Concat(copies.Select(c => (Id: c.NetworkMessageId, c.Threats, Campaign: Campaign(c.Sender, c.Subject)))).ToList();
        var reported = Ids(incident.MailMessages.Select(m => m.NetworkMessageId));
        var judged = Ids(messages.Where(m => m.Threats.Any(DecisionEngine.MaliciousThreats.Contains)).Select(m => m.Id));
        if (!judged.Overlaps(reported))
        {
            return Ids([]);
        }

        // A link domain or an attachment in common isn't enough for either (EmailCopy.SharesVerdict).
        var related = Ids(reported.Concat(copies.Where(c => c.SharesVerdict).Select(c => c.NetworkMessageId)));
        if (!reported.IsSubsetOf(judged))
        {
            var campaigns = messages.Where(m => reported.Contains(m.Id) && judged.Contains(m.Id)).Select(m => m.Campaign).OfType<string>()
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            related.IntersectWith(messages.Where(m => m.Campaign is { } c && campaigns.Contains(c)).Select(m => m.Id));
        }

        related.UnionWith(judged);
        return related;
    }

    private static HashSet<string> Ids(IEnumerable<string> ids) => new(ids, StringComparer.OrdinalIgnoreCase);

    private static string? Campaign(string? sender, string? subject) =>
        string.IsNullOrWhiteSpace(sender) || string.IsNullOrWhiteSpace(subject) ? null : $"{sender.Trim()}\n{subject.Trim()}";
}
