namespace Soar.Core.Model;

[System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter<StepExecution>))]
public enum StepExecution
{
    /// <summary>Kill switch is Off: do nothing.</summary>
    Skip,

    /// <summary>Run the action pipeline in DryRun: guards and audit, no API call, no approval card.</summary>
    DryRun,

    /// <summary>Run now.</summary>
    Execute,

    /// <summary>Ask for approval in Teams first.</summary>
    AwaitApproval,
}

public static class ModePolicy
{
    /// <summary>Combines the global mode with the mode the decision engine planned for one step.</summary>
    public static StepExecution Resolve(SoarMode mode, ActionMode planned) => mode switch
    {
        SoarMode.Off => StepExecution.Skip,
        _ when planned == ActionMode.Notify => StepExecution.Execute,
        SoarMode.DryRun => StepExecution.DryRun,
        SoarMode.ApprovalOnly => StepExecution.AwaitApproval,
        SoarMode.Enforce => planned == ActionMode.Auto ? StepExecution.Execute : StepExecution.AwaitApproval,
        _ => StepExecution.Skip,
    };

    /// <summary>The stricter of the client's mode and a playbook's own mode. A playbook can never loosen the client's mode.</summary>
    public static SoarMode Cap(SoarMode mode, SoarMode? cap) => cap is { } c && c < mode ? c : mode;

    /// <summary>Whether an action with this mode needs a named approver before it can run under <paramref name="mode"/>.</summary>
    public static bool RequiresApprover(SoarMode mode, ActionMode actionMode) =>
        actionMode != ActionMode.Notify && (mode == SoarMode.ApprovalOnly || actionMode == ActionMode.RequiresApproval);
}
