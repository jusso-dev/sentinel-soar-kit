using System.Text.Json;
using Soar.Core.Abstractions;
using Soar.Core.Actions.Users;
using Soar.Core.Guards;
using Soar.Core.Model;

namespace Soar.Core.Actions.Mailbox;

/// <summary>
/// Deletes one inbox rule (DESIGN.md 7.6). Target is the user; parameter <c>ruleId</c>. Always
/// approval-gated. Graph MailboxSettings.ReadWrite. The rule's definition is kept in the audit message so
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

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var ruleId = request.GetParameter(RuleIdParameter)!;
        var existing = (await rules.ListInboxRulesAsync(request.TargetId, ct).ConfigureAwait(false)).FirstOrDefault(r => r.Id == ruleId);
        if (existing is null)
        {
            return ActionResult.Skipped("The rule no longer exists.", GuardCodes.NotFound);
        }

        await rules.DeleteInboxRuleAsync(request.TargetId, ruleId, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Inbox rule deleted. Definition: {JsonSerializer.Serialize(existing)}", ruleId);
    }

    /// <summary>Graph message rule IDs are short base64 strings.</summary>
    public static bool IsRuleId(string? value) =>
        value is { Length: > 0 and <= 512 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '=' or '+' or '/' or '-' or '_');
}
