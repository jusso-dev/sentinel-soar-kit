using Soar.Core.Model;

namespace Soar.Core.Actions;

/// <summary>One response action (DESIGN.md 11.3). Implementations derive from <see cref="ResponseActionBase"/>.</summary>
public interface IResponseAction
{
    /// <summary>Stable name, for example <c>isolate-device</c>. See <see cref="ActionNames"/>.</summary>
    string Name { get; }

    ActionMode DefaultMode { get; }

    TargetKind TargetKind { get; }

    /// <summary>True when <see cref="RollbackAsync"/> can really undo the action, so it's offered by the undo playbook.</summary>
    bool CanUndo { get; }

    /// <summary>
    /// How long having done it counts as done, on one incident. Null means for good. Revoking sessions stops the attacker
    /// who's there now, not one who signs in again tomorrow, so a new alert then has to be able to do it again.
    /// </summary>
    TimeSpan? DoneFor { get; }

    /// <summary>The mode for this specific request. Most actions return <see cref="DefaultMode"/>.</summary>
    ActionMode ModeFor(ActionRequest request);

    Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Identifies this action on this target in this incident: the same key means the same thing done twice.</summary>
    string KeyFor(ActionRequest request);

    /// <summary>
    /// Whether this was done and still counts, or this same run was in the middle of it when the app stopped. Then
    /// <see cref="ExecuteAsync"/> has to finish it, whatever has changed since.
    /// </summary>
    Task<bool> HasBegunAsync(ActionRequest request, CancellationToken ct);

    /// <summary>
    /// The incident whose run last went ahead with what this record did, when that isn't the record's own: undoing it would
    /// lift what that one asked for. Null when there's none. <paramref name="alsoKnownAs"/> is the same target under other
    /// names, such as an account's sign-in name and object ID.
    /// </summary>
    Task<string?> LastReliedOnByAsync(ActionRecord record, IReadOnlyCollection<string> alsoKnownAs, CancellationToken ct);

    /// <summary>Runs the full pipeline: switches, idempotency, guards, approval, DryRun, API call, audit.</summary>
    Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Undoes the action. The caller has already checked <paramref name="approvedBy"/>; it's recorded in the audit row.</summary>
    Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct, string? approvedBy = null);
}

/// <summary>An action the API accepts first and carries out later, so having been accepted doesn't mean it took effect.</summary>
public interface IConfirmableAction : IResponseAction
{
    /// <summary>What became of it: succeeded, failed, or null while that isn't known.</summary>
    Task<ActionResult?> ConfirmAsync(ActionRequest request, ActionResult submitted, CancellationToken ct);

    /// <summary>The same for undoing it. An undo that didn't happen can be offered again.</summary>
    Task<ActionResult?> ConfirmRollbackAsync(ActionRecord record, ActionResult submitted, string? approvedBy, CancellationToken ct);
}

public static class ResponseActionExtensions
{
    /// <summary>Whether something done earlier still counts as done (<see cref="IResponseAction.DoneFor"/>).</summary>
    public static bool StillDone(this IResponseAction action, State.DoneAction done, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(done);
        return action.DoneFor is not { } period || now - done.At < period;
    }
}

/// <summary>Finds actions by name.</summary>
public interface IActionCatalog
{
    IResponseAction Find(string name);
    bool TryGet(string name, out IResponseAction action);
}

public sealed class ActionCatalog : IActionCatalog
{
    private readonly Dictionary<string, IResponseAction> _actions;

    public ActionCatalog(IEnumerable<IResponseAction> actions) =>
        _actions = actions.ToDictionary(a => a.Name, StringComparer.Ordinal);

    public IResponseAction Find(string name) =>
        _actions.TryGetValue(name, out var action) ? action : throw new KeyNotFoundException($"Unknown action '{name}'.");

    public bool TryGet(string name, out IResponseAction action) => _actions.TryGetValue(name, out action!);
}
