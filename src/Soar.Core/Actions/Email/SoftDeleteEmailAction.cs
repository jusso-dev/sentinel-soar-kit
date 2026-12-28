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
    private const string Junk = "Junk";

    /// <summary>
    /// The parameters of the steps that remove one message: one step for the copies in Junk, if any, and one for the rest. Undo
    /// then puts each back with a call of its own. A phish mustn't go from Junk to the inbox because somebody undid something.
    /// </summary>
    public static IEnumerable<Dictionary<string, string>> ByFolder(string messageId, IEnumerable<string> recipients, IEnumerable<EmailCopy> copies)
    {
        var junk = copies.Where(c => string.Equals(c.NetworkMessageId, messageId, StringComparison.OrdinalIgnoreCase)
                && c.DeliveryLocation?.Contains(Junk, StringComparison.OrdinalIgnoreCase) == true)
            .Select(c => c.Recipient).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in recipients.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).GroupBy(junk.Contains).OrderBy(g => g.Key))
        {
            var parameters = new Dictionary<string, string> { [RecipientsParameter] = string.Join(',', folder) };
            if (folder.Key)
            {
                parameters[FromParameter] = Junk;
            }

            yield return parameters;
        }
    }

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

        var junk = record.Parameters?.GetValueOrDefault(FromParameter) == Junk;
        var tracking = await email.RemediateAsync(
            record.TargetId, recipients, junk ? EmailRemediationAction.MoveToJunk : EmailRemediationAction.MoveToInbox,
            $"SOAR restore {record.TargetId}", "Rollback of SOAR soft delete", ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Move to {(junk ? "Junk" : "inbox")} submitted for {recipients.Count} recipient(s).", tracking);
    }

    public static IReadOnlyList<string> ParseRecipients(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : [.. value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)];
}
