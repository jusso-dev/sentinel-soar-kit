using Microsoft.Azure.Functions.Worker;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Workflow;

namespace Soar.Responder.Activities;

/// <summary>Thin activity wrappers (DESIGN.md 11.2). No logic here.</summary>
public sealed class SoarActivities(WorkflowServices workflow, ApprovalValidator approvals)
{
    [Function(nameof(PlanActivity))]
    public Task<PlanResult> PlanActivity([ActivityTrigger] WorkflowInput input, FunctionContext context) =>
        workflow.PlanAsync(input, Ct(context));

    [Function(nameof(RunStepActivity))]
    public Task<ActionResult> RunStepActivity([ActivityTrigger] RunStepInput input, FunctionContext context) =>
        workflow.RunStepAsync(input, Ct(context));

    [Function(nameof(RequestApprovalActivity))]
    public Task RequestApprovalActivity([ActivityTrigger] ApprovalRequest request, FunctionContext context) =>
        workflow.RequestApprovalAsync(request, Ct(context));

    [Function(nameof(ValidateApprovalActivity))]
    public Task<ApprovalCheck> ValidateApprovalActivity([ActivityTrigger] ValidateApprovalInput input, FunctionContext context)
    {
        ArgumentNullException.ThrowIfNull(input);
        return approvals.ValidateAsync(input.Decision, input.Steps, Ct(context));
    }

    [Function(nameof(AuditNotRunActivity))]
    public Task AuditNotRunActivity([ActivityTrigger] WriteBackInput input, FunctionContext context) =>
        workflow.AuditNotRunAsync(input, Ct(context));

    [Function(nameof(WriteBackActivity))]
    public Task WriteBackActivity([ActivityTrigger] WriteBackInput input, FunctionContext context) =>
        workflow.WriteBackAsync(input, Ct(context));

    [Function(nameof(ConfirmActivity))]
    public Task<IReadOnlyList<ActionResult?>> ConfirmActivity([ActivityTrigger] ConfirmInput input, FunctionContext context) =>
        workflow.ConfirmAsync(input, Ct(context));

    [Function(nameof(WriteConfirmationActivity))]
    public Task WriteConfirmationActivity([ActivityTrigger] WriteBackInput input, FunctionContext context) =>
        workflow.WriteConfirmationAsync(input, Ct(context));

    private static CancellationToken Ct(FunctionContext context) => context?.CancellationToken ?? CancellationToken.None;
}
