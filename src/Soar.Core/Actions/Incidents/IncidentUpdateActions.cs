using System.Security.Cryptography;
using System.Text;
using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Incidents;

/// <summary>
/// Base for actions that only change the Sentinel incident being handled. They touch nothing in Entra, Defender
/// or Exchange, so they're Auto, and need no API role beyond Microsoft Sentinel Responder on the workspace.
/// </summary>
public abstract class IncidentUpdateActionBase(ActionServices services) : ResponseActionBase(services)
{
    public override ActionMode DefaultMode => ActionMode.Auto;
    public override TargetKind TargetKind => TargetKind.Incident;

    /// <summary>Null when the parameters are fine, otherwise what's wrong.</summary>
    protected abstract string? CheckParameters(ActionRequest request);

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Task.FromResult(
            !SentinelIncidentParser.IsIncidentArmId(request.TargetId) || !string.Equals(request.TargetId, request.IncidentArmId, StringComparison.OrdinalIgnoreCase)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "Can only change the incident being handled.")
            : CheckParameters(request) is { } problem
                ? GuardResult.Deny(GuardCodes.InvalidTarget, problem)
            : GuardResult.Allow());
    }
}

/// <summary>Adds a task to the incident's checklist, so an analyst knows what to do next. Parameters <c>title</c>, <c>description</c>.</summary>
public sealed class AddIncidentTaskAction(ActionServices services, IIncidentWriter incidents) : IncidentUpdateActionBase(services)
{
    public const string TitleParameter = "title";
    public const string DescriptionParameter = "description";
    public const int MaxTitle = 150;
    public const int MaxDescription = 3000;

    public override string Name => ActionNames.AddIncidentTask;

    protected override string IdempotencyTarget(ActionRequest request) => $"{request.TargetId}|{request.GetParameter(TitleParameter)}";

    protected override string? CheckParameters(ActionRequest request) =>
        string.IsNullOrWhiteSpace(request.GetParameter(TitleParameter)) ? "The task has no title." : null;

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var title = Limit(request.GetParameter(TitleParameter)!, MaxTitle);
        var description = Limit(request.GetParameter(DescriptionParameter) ?? "", MaxDescription);
        await incidents.AddTaskAsync(request.TargetId, TaskId(request.TargetId, title), title, description, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Task added: {title}");
    }

    /// <summary>Same incident and title, same ID, so a retry after a lost response can't add the task twice.</summary>
    internal static Guid TaskId(string incidentArmId, string title) =>
        new(SHA256.HashData(Encoding.UTF8.GetBytes($"{incidentArmId.ToUpperInvariant()}\n{title}")).AsSpan(0, 16));

    private static string Limit(string value, int max)
    {
        if (value.Length <= max)
        {
            return value;
        }

        if (max > 0 && char.IsHighSurrogate(value[max - 1]))
        {
            max--;
        }

        return value[..max];
    }
}

/// <summary>Adds tags to the incident. Parameter <c>tags</c>, comma-separated. The <c>soar-</c> prefix is the kit's own.</summary>
public sealed class TagIncidentAction(ActionServices services, IIncidentWriter incidents) : IncidentUpdateActionBase(services)
{
    public const string TagsParameter = "tags";

    public override string Name => ActionNames.TagIncident;

    protected override string IdempotencyTarget(ActionRequest request) =>
        $"{request.TargetId}|{string.Join(',', Tags(request).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase))}";

    protected override string? CheckParameters(ActionRequest request)
    {
        var tags = Tags(request);
        return tags.Length == 0 ? "No tags given."
            : tags.Any(t => !IsAllowedTag(t)) ? "Tags must be 1 to 100 characters and can't start with soar-, which the kit uses to steer itself."
            : null;
    }

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var tags = Tags(request);
        await incidents.AddLabelsAsync(request.TargetId, tags, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Tagged {string.Join(", ", tags)}.");
    }

    public static bool IsAllowedTag(string tag) =>
        tag is { Length: > 0 and <= 100 } && !tag.StartsWith("soar-", StringComparison.OrdinalIgnoreCase) && !tag.Any(c => char.IsControl(c) || c == ',');

    private static string[] Tags(ActionRequest request) =>
        (request.GetParameter(TagsParameter) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>Assigns the incident to a person, only when nobody owns it. Parameter <c>owner</c>: UPN or object ID.</summary>
public sealed class AssignIncidentAction(ActionServices services, IIncidentWriter incidents, IUserDirectory directory) : IncidentUpdateActionBase(services)
{
    public const string OwnerParameter = "owner";

    public override string Name => ActionNames.AssignIncident;

    protected override string? CheckParameters(ActionRequest request) =>
        EntityValidator.IsUserTarget(request.GetParameter(OwnerParameter)) ? null : "The owner must be a UPN or an Entra object ID.";

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        var owner = await directory.GetUserAsync(request.GetParameter(OwnerParameter)!, ct).ConfigureAwait(false);
        if (owner is null)
        {
            return ActionResult.Skipped("Owner not found in Entra ID.", GuardCodes.NotFound);
        }

        return await incidents.AssignIfUnownedAsync(request.TargetId, owner, ct).ConfigureAwait(false)
            ? ActionResult.Succeeded($"Assigned to {owner.UserPrincipalName}.")
            : ActionResult.Skipped("The incident already has an owner, so it was left alone.", GuardCodes.AlreadyOwned);
    }
}

/// <summary>Changes the incident's severity. Parameter <c>severity</c>.</summary>
public sealed class SetIncidentSeverityAction(ActionServices services, IIncidentWriter incidents) : IncidentUpdateActionBase(services)
{
    public const string SeverityParameter = "severity";

    public override string Name => ActionNames.SetIncidentSeverity;

    protected override string IdempotencyTarget(ActionRequest request) => $"{request.TargetId}|{request.GetParameter(SeverityParameter)}";

    protected override string? CheckParameters(ActionRequest request) =>
        TrySeverity(request, out _) ? null : "The severity must be Informational, Low, Medium or High.";

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        TrySeverity(request, out var severity);
        await incidents.SetSeverityAsync(request.TargetId, severity, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Severity set to {severity}.");
    }

    private static bool TrySeverity(ActionRequest request, out IncidentSeverity severity)
    {
        var raw = request.GetParameter(SeverityParameter);
        if (!string.IsNullOrEmpty(raw) && char.IsAsciiLetter(raw[0])
            && Enum.TryParse(raw, ignoreCase: true, out severity) && Enum.IsDefined(severity))
        {
            return true;
        }

        severity = default;
        return false;
    }
}
