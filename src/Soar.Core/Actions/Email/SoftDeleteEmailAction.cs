using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Email;

/// <summary>
/// Soft deletes a message for its recipients with Graph <c>analyzedEmails/remediate</c> (DESIGN.md 6.5, 7.1).
/// Target is the network message ID; parameter <c>recipients</c> is a comma-separated list of addresses.
/// Auto by default; the decision engine plans approval when Defender's verdict isn't malicious.
/// Rollback moves the message back to where it was: the inbox, or Junk when parameter <c>from</c> says so.
/// </summary>
public sealed class SoftDeleteEmailAction(ActionServices services, IEmailRemediationClient email) : ResponseActionBase(services)
{
    public const string RecipientsParameter = "recipients";
    public const string FromParameter = "from";
    private const string Inbox = "Inbox";
    private const string Junk = "Junk";
    private const string Deleted = "Deleted items";

    /// <summary>
    /// The search for copies didn't say. It leaves out mail that Defender has removed already, so that's often the reason, and
    /// putting such a mail in the inbox would undo Defender's work and not the kit's.
    /// </summary>
    public const string Unknown = "Unknown";

    /// <summary>
    /// The parameters of the steps that remove one message: one step for each folder its copies were in. Undo then puts each
    /// back with a call of its own. A phish mustn't get to the inbox because somebody undid something.
    /// </summary>
    public static IEnumerable<Dictionary<string, string>> ByFolder(string messageId, IEnumerable<string> recipients, IEnumerable<EmailCopy> copies)
    {
        var folders = copies.Where(c => string.Equals(c.NetworkMessageId, messageId, StringComparison.OrdinalIgnoreCase))
            .GroupBy(c => c.Recipient, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => FolderOf(g.First().DeliveryLocation), StringComparer.OrdinalIgnoreCase);
        return recipients.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
            .GroupBy(r => folders.GetValueOrDefault(r, Unknown)).OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => g.Key == Inbox
                ? new Dictionary<string, string> { [RecipientsParameter] = string.Join(',', g) }
                : new() { [RecipientsParameter] = string.Join(',', g), [FromParameter] = g.Key });
    }

    // LatestDeliveryLocation: "Inbox/folder", "Junk folder", "Deleted items", "Quarantine", "On-premises/external" and so on.
    private static string FolderOf(string? location) =>
        location is null ? Unknown
        : location.Contains("junk", StringComparison.OrdinalIgnoreCase) ? Junk
        : location.Contains("deleted", StringComparison.OrdinalIgnoreCase) ? Deleted
        : location.Contains("inbox", StringComparison.OrdinalIgnoreCase) ? Inbox
        : Unknown;

    protected override string ReliedOnDetail(ActionRequest request) => request.GetParameter(RecipientsParameter) ?? "";

    protected override bool SameReliance(string noted, ActionRecord record) =>
        ParseRecipients(noted).Intersect(ParseRecipients(record.Parameters?.GetValueOrDefault(RecipientsParameter)), StringComparer.OrdinalIgnoreCase).Any();

    public override string Name => ActionNames.SoftDeleteEmail;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.Auto;
    public override TargetKind TargetKind => TargetKind.Email;

    /// <summary>
    /// The recipients too: a later alert on the same message can bring mailboxes the first run didn't know about, and
    /// "already done" would leave it in them.
    /// </summary>
    protected override string IdempotencyTarget(ActionRequest request) =>
        $"{request.TargetId}|{string.Join(',', ParseRecipients(request.GetParameter(RecipientsParameter)).Order(StringComparer.OrdinalIgnoreCase))}";

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct)
    {
        if (!EntityValidator.IsNetworkMessageId(request.TargetId))
        {
            return Task.FromResult(GuardResult.Deny(GuardCodes.InvalidTarget, "Target is not a valid network message ID."));
        }

        var recipients = ParseRecipients(request.GetParameter(RecipientsParameter));
        return Task.FromResult(recipients.Count > 0 && recipients.All(EntityValidator.IsEmailAddress)
            ? GuardResult.Allow()
            : GuardResult.Deny(GuardCodes.InvalidTarget, "Recipients are missing or invalid."));
    }

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var recipients = ParseRecipients(request.GetParameter(RecipientsParameter));
        var tracking = await email.RemediateAsync(
            request.TargetId, recipients, EmailRemediationAction.SoftDelete,
            $"SOAR soft delete {request.TargetId}", request.Reason, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Soft delete submitted for {recipients.Count} recipient(s).", tracking);
    }

    // Moving mail back that never left changes nothing.
    protected override bool UndoIsHarmless => true;

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (!EntityValidator.IsNetworkMessageId(record.TargetId))
        {
            return ActionResult.Skipped("Recorded target is not a valid network message ID.", GuardCodes.InvalidTarget);
        }

        var recipients = ParseRecipients(record.Parameters?.GetValueOrDefault(RecipientsParameter));
        if (recipients.Count == 0 || !recipients.All(EntityValidator.IsEmailAddress))
        {
            return ActionResult.Skipped("No valid recipients recorded, so there's nothing to restore.", GuardCodes.InvalidTarget);
        }

        var from = record.Parameters?.GetValueOrDefault(FromParameter) ?? Inbox;
        if (from == Unknown)
        {
            return ActionResult.Skipped("The kit doesn't know which folder this mail was in, so it isn't moved.", GuardCodes.NotFound);
        }

        var tracking = await email.RemediateAsync(
            record.TargetId, recipients, from switch { Junk => EmailRemediationAction.MoveToJunk, Deleted => EmailRemediationAction.MoveToDeletedItems, _ => EmailRemediationAction.MoveToInbox },
            $"SOAR restore {record.TargetId}", "Rollback of SOAR soft delete", ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Move to {(from == Inbox ? "inbox" : from)} submitted for {recipients.Count} recipient(s).", tracking);
    }

    /// <summary>
    /// A later run can remove the same mail again with other recipients beside them. The first record is the one that knows where
    /// each was, so only the others are added. Two records for one mailbox could send it to two places.
    /// </summary>
    protected override ActionRecord? ToRecord(ActionRecord record, IReadOnlyList<ActionRecord> onRecord)
    {
        var known = onRecord.Where(r => !r.Unsure && r.ActionName == Name && r.Key != record.Key
                && string.Equals(r.TargetId, record.TargetId, StringComparison.OrdinalIgnoreCase)
                && (FromOf(r) != Unknown || FromOf(record) == Unknown))
            .SelectMany(r => ParseRecipients(r.Parameters?.GetValueOrDefault(RecipientsParameter))).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var added = ParseRecipients(record.Parameters?.GetValueOrDefault(RecipientsParameter)).Where(r => !known.Contains(r)).ToList();
        return known.Count == 0 ? record
            : added.Count == 0 ? null
            : record with { Parameters = new Dictionary<string, string>(record.Parameters!) { [RecipientsParameter] = string.Join(',', added) } };
    }

    private static string? FromOf(ActionRecord record) => record.Parameters?.GetValueOrDefault(FromParameter);

    public static IReadOnlyList<string> ParseRecipients(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : [.. value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)];
}
