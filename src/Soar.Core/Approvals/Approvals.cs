using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Approvals;

/// <summary>What the approval Logic App posts back to the approval callback (DESIGN.md 5.5).</summary>
public sealed record ApprovalDecision(bool Approved, string ResponderUpn, string? Comment = null)
{
    /// <summary>The <see cref="ApprovalRequest.CardId"/> this answers. Null from an approval workflow deployed before cards had one.</summary>
    public string? CardId { get; init; }

    /// <summary>Teams didn't take the card, so nobody was asked. Not a decision by anyone.</summary>
    public bool NotPosted { get; init; }
}

/// <summary>What the orchestration sends to <c>la-approval</c> to post a Teams card.</summary>
public sealed record ApprovalRequest(
    string InstanceId,
    string IncidentArmId,
    string IncidentTitle,
    IncidentSeverity Severity,
    IReadOnlyList<PlannedStep> Steps,
    IReadOnlyList<string> Notes,
    TimeSpan Timeout,
    string CorrelationId)
{
    public string Playbook { get; init; } = "";

    /// <summary>Which card this is, when the plan is too long for one.</summary>
    public int Card { get; init; } = 1;
    public int Cards { get; init; } = 1;

    /// <summary>Tells one card's answer from another's. The Logic App sends it back with the decision.</summary>
    public string? CardId { get; init; }

    /// <summary>For building the card. Not sent to the Logic App.</summary>
    public IncidentContext? Incident { get; init; }
}

/// <summary>Posts an approval card through the <c>approval</c> Logic App workflow (DESIGN.md 5.5).</summary>
public interface IApprovalRequester
{
    Task RequestAsync(ApprovalRequest request, System.Text.Json.Nodes.JsonObject card, CancellationToken ct);
}

public sealed record ApprovalCheck(bool Valid, string? Code = null, string? Reason = null)
{
    public static ApprovalCheck Ok() => new(true);
    public static ApprovalCheck Reject(string code, string reason) => new(false, code, reason);
}

/// <summary>
/// The responder doesn't trust the Teams card alone. A decision, approve or deny, only counts if the person is in
/// <c>SOAR-Approvers</c> and isn't the subject of any user action on the card. Otherwise anyone in the channel,
/// including a compromised target, could cancel containment with Deny.
/// </summary>
public sealed class ApprovalValidator(
    IUserDirectory directory,
    IOptionsMonitor<SoarOptions> options,
    ILogger<ApprovalValidator> logger)
{
    public async Task<ApprovalCheck> ValidateAsync(ApprovalDecision decision, IReadOnlyList<PlannedStep> steps, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(steps);

        if (!EntityValidator.IsUpn(decision.ResponderUpn))
        {
            return ApprovalCheck.Reject(GuardCodes.NotApprover, "Approver UPN is missing or invalid.");
        }

        var groupId = options.CurrentValue.Approvals.ApproverGroupId;
        if (!EntityValidator.IsGuid(groupId))
        {
            return ApprovalCheck.Reject(GuardCodes.Misconfigured, "Approvals:ApproverGroupId is not set, so approvals are refused.");
        }

        try
        {
            var approver = await directory.GetUserAsync(decision.ResponderUpn, ct).ConfigureAwait(false);
            if (approver is null || !approver.AccountEnabled)
            {
                return ApprovalCheck.Reject(GuardCodes.NotApprover, "Approver not found or disabled.");
            }

            foreach (var person in steps.Select(Subject).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s!))
            {
                if (string.Equals(person, approver.Id, StringComparison.OrdinalIgnoreCase)
                    || (!string.IsNullOrWhiteSpace(approver.UserPrincipalName)
                        && string.Equals(person, approver.UserPrincipalName, StringComparison.OrdinalIgnoreCase))
                    || string.Equals(person, decision.ResponderUpn, StringComparison.OrdinalIgnoreCase))
                {
                    return ApprovalCheck.Reject(GuardCodes.SelfApproval, "An approver can't approve an action against their own account.");
                }
            }

            if (!await directory.IsMemberOfGroupAsync(approver.Id, groupId, ct).ConfigureAwait(false))
            {
                return ApprovalCheck.Reject(GuardCodes.NotApprover, $"{decision.ResponderUpn} is not in the approver group.");
            }

            return decision.Approved
                ? ApprovalCheck.Ok()
                : ApprovalCheck.Reject(GuardCodes.Denied, $"Denied by {decision.ResponderUpn}.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Approver check failed for {Approver}", decision.ResponderUpn);
            return ApprovalCheck.Reject(GuardCodes.GuardError, "Approver check failed, so the approval is refused.");
        }
    }

    /// <summary>Whose account a step is about. A consent is aimed at the grant, and the person is a parameter.</summary>
    private static string? Subject(PlannedStep step) => step.TargetKind switch
    {
        TargetKind.User => step.TargetId,
        TargetKind.Grant => step.Parameters?.GetValueOrDefault(Actions.Apps.RevokeOAuthGrantAction.PrincipalIdParameter),
        _ => null,
    };
}
