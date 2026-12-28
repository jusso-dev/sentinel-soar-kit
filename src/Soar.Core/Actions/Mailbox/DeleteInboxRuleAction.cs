using System.Text.Json;
using Soar.Core.Abstractions;
using Soar.Core.Actions.Users;
using Soar.Core.Guards;
using Soar.Core.Model;

namespace Soar.Core.Actions.Mailbox;

/// <summary>
/// Deletes one inbox rule (DESIGN.md 7.6). Target is the user; parameter <c>ruleId</c>. Always
/// approval-gated. Graph MailboxSettings.ReadWrite. The rule's definition goes in the incident comment so
/// an admin can recreate it; there's no automated rollback.
/// </summary>
public sealed class DeleteInboxRuleAction(ActionServices services, ProtectedIdentityGuard guard, IMailboxRuleClient rules)
    : UserActionBase(services, guard)
{
    public const string RuleIdParameter = "ruleId";

    public override string Name => ActionNames.DeleteInboxRule;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;

    // Several rules on one user are separate actions.
    protected override string IdempotencyTarget(ActionRequest request) => $"{request.TargetId}|{request.GetParameter(RuleIdParameter)}";

    public override async Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct)
    {
        var ruleId = request.GetParameter(RuleIdParameter);
        if (!IsRuleId(ruleId))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Missing or invalid ruleId.");
        }

        return await base.CheckGuardsAsync(request, ct).ConfigureAwait(false);
    }

    protected override async Task<ActionResult?> LookFirstAsync(ActionRequest request, CancellationToken ct) =>
        await FindAsync(request, ct).ConfigureAwait(false) is null ? Gone : null;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        if (await FindAsync(request, ct).ConfigureAwait(false) is not { } rule)
        {
            return Gone;
        }

        try
        {
            await rules.DeleteInboxRuleAsync(request.TargetId, rule.Id, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // This is the only copy of the definition. If the rule was deleted and only the answer got lost, it mustn't go too.
            if (await FindAsync(request, ct).ConfigureAwait(false) is not null)
            {
                throw;
            }
        }

        return ActionResult.Succeeded($"Inbox rule deleted. Definition: {JsonSerializer.Serialize(rule)}", rule.Id);
    }

    protected override bool CanFindOwnWork => true;

    // The rule was there when this run looked. Its definition went with the app that stopped; the plan has a summary.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        await FindAsync(request, ct).ConfigureAwait(false) is null
            ? ActionResult.Succeeded($"Inbox rule deleted. What it did: {request.GetParameter("summary") ?? "see the plan"}.", request.GetParameter(RuleIdParameter))
            : null;

    private static ActionResult Gone => ActionResult.Skipped("The rule no longer exists.", GuardCodes.NotFound);

    private async Task<InboxRule?> FindAsync(ActionRequest request, CancellationToken ct) =>
        (await rules.ListInboxRulesAsync(request.TargetId, ct).ConfigureAwait(false)).FirstOrDefault(r => r.Id == request.GetParameter(RuleIdParameter));

    /// <summary>Graph message rule IDs are short base64 strings.</summary>
    public static bool IsRuleId(string? value) =>
        value is { Length: > 0 and <= 512 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '=' or '+' or '/' or '-' or '_');
}
