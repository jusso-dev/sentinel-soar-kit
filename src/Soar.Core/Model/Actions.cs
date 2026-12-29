namespace Soar.Core.Model;

/// <summary>A request to run one response action against one target (DESIGN.md 11.3).</summary>
public sealed record ActionRequest(
    string IncidentArmId,
    string TargetId,
    string Reason,
    string? ApprovedBy,
    string CorrelationId,
    string Playbook = "",
    IReadOnlyDictionary<string, string>? Parameters = null,
    IncidentContext? Incident = null,
    SoarMode? ModeCap = null)
{
    public string? GetParameter(string name) =>
        Parameters is not null && Parameters.TryGetValue(name, out var value) ? value : null;
}

public sealed record ActionResult(ActionStatus Status, string Message, string? ExternalId = null, string? ErrorCode = null)
{
    public static ActionResult Succeeded(string message, string? externalId = null) => new(ActionStatus.Succeeded, message, externalId);
    public static ActionResult Skipped(string message, string? errorCode = null) => new(ActionStatus.Skipped, message, null, errorCode);
    public static ActionResult Failed(string message, string errorCode) => new(ActionStatus.Failed, message, null, errorCode);
    public static ActionResult Disabled(string message) => new(ActionStatus.Disabled, message);
    public static ActionResult DryRun(string message) => new(ActionStatus.DryRun, message);
}

/// <summary>
/// What is needed to undo an action that already ran. Kept per incident in <see cref="State.IActionHistory"/>.
/// <see cref="Key"/> is the idempotency key, cleared on undo so the action can run again later.
/// </summary>
public sealed record ActionRecord(
    string IncidentArmId,
    string ActionName,
    string TargetId,
    string? ExternalId,
    string CorrelationId,
    IReadOnlyDictionary<string, string>? Parameters = null,
    string? Key = null,
    DateTimeOffset? At = null)
{
    /// <summary>The API's answer got lost, so it may have been done or not. Undo offers it, and says so.</summary>
    public bool Unsure { get; init; }
}

public sealed record GuardResult(bool Allowed, string? Code = null, string? Reason = null)
{
    public static GuardResult Allow() => new(true);
    public static GuardResult Deny(string code, string reason) => new(false, code, reason);
}

/// <summary>Stable guard and skip codes. They end up in incident tags as <c>soar-skipped:&lt;code&gt;</c>.</summary>
public static class GuardCodes
{
    public const string Protected = "protected";
    public const string InvalidTarget = "invalid-target";
    public const string NotFound = "not-found";
    public const string Allowlisted = "allowlisted";

    /// <summary>Blocking it would take a service from the whole organisation, such as Microsoft's sign-in page.</summary>
    public const string SharedService = "shared-service";
    public const string GuardError = "guard-error";
    public const string ApprovalRequired = "approval-required";
    public const string AlreadyPending = "already-pending";
    public const string Denied = "denied";
    public const string SelfApproval = "self-approval";
    public const string NotApprover = "not-approver";
    public const string Misconfigured = "misconfigured";
    public const string TimedOut = "timed-out";
    public const string AlreadyOwned = "already-owned";

    /// <summary>The target is already the way the action would leave it, and the kit didn't do that.</summary>
    public const string AlreadySet = "already-set";

    /// <summary>Undone or done again since, so what became of this one no longer matters.</summary>
    public const string Superseded = "superseded";

    /// <summary>The API accepted the action but hasn't carried it out, for example because the device is offline.</summary>
    public const string NotConfirmed = "not-confirmed";

    /// <summary>The API accepted the action and then didn't carry it out. Its earlier "Succeeded" row doesn't count.</summary>
    public const string NotApplied = "not-applied";

    /// <summary>The incident isn't what it was when the decision was made.</summary>
    public const string IncidentChanged = "incident-changed";

    /// <summary>The incident was closed as a false positive or benign while its approval card was open.</summary>
    public const string IncidentClosed = "incident-closed";

    /// <summary>Somebody switched the playbook off, or set it to DryRun, while its approval card was open.</summary>
    public const string PlaybookOff = "playbook-off";

    /// <summary>Another incident came to rely on the containment after the undo card was made.</summary>
    public const string ReliedOn = "relied-on";
}
