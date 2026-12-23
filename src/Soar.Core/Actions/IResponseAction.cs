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

    /// <summary>The mode for this specific request. Most actions return <see cref="DefaultMode"/>.</summary>
    ActionMode ModeFor(ActionRequest request);

    Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Identifies this action on this target in this incident: the same key means the same thing done twice.</summary>
    string KeyFor(ActionRequest request);

    /// <summary>Runs the full pipeline: switches, idempotency, guards, approval, DryRun, API call, audit.</summary>
    Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct);

    /// <summary>Undoes the action. The caller has already checked <paramref name="approvedBy"/>; it's recorded in the audit row.</summary>
    Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct, string? approvedBy = null);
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
