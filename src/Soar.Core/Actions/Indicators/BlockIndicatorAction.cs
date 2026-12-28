using Soar.Core.Abstractions;
using Soar.Core.Guards;
using Soar.Core.Model;

namespace Soar.Core.Actions.Indicators;

/// <summary>
/// Adds a Block indicator in Defender with an expiry (DESIGN.md 6.4). Target is the indicator value;
/// parameter <c>indicatorType</c> is an <see cref="IndicatorType"/> name. File hashes and URLs are Auto;
/// IPs and domains need approval because they're more likely to hit something the business needs.
/// Rollback deletes the indicator by the ID stored in the undo record.
/// </summary>
public sealed class BlockIndicatorAction(ActionServices services, AllowlistGuard guard, IDefenderClient defender)
    : ResponseActionBase(services)
{
    public const string IndicatorTypeParameter = "indicatorType";
    private const string TitlePrefix = "SOAR block: ";

    public override string Name => ActionNames.BlockIndicator;
    public override bool CanUndo => true;
    public override ActionMode DefaultMode => ActionMode.RequiresApproval;
    public override TargetKind TargetKind => TargetKind.Indicator;

    public override ActionMode ModeFor(ActionRequest request) =>
        TryGetType(request, out var type) ? DefaultModeFor(type) : ActionMode.RequiresApproval;

    public static ActionMode DefaultModeFor(IndicatorType type) => type switch
    {
        IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5 or IndicatorType.Url => ActionMode.Auto,
        _ => ActionMode.RequiresApproval,
    };

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        Task.FromResult(TryGetType(request, out var type)
            ? guard.Check(type, request.TargetId)
            : GuardResult.Deny(GuardCodes.InvalidTarget, "Missing or unknown indicatorType parameter."));

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        TryGetType(request, out var type);
        // Defender has one entry per value, and submitting replaces it. The client's own could say "Allowed", and undo would
        // delete it. One the kit made for another incident is fine to renew.
        if (await defender.FindIndicatorAsync(type, request.TargetId, ct).ConfigureAwait(false) is { } existing
            && existing.Title?.StartsWith(TitlePrefix, StringComparison.Ordinal) != true)
        {
            return ActionResult.Skipped($"Defender already has an indicator for this that the kit didn't make (action {existing.Action}), so it was left alone.", GuardCodes.AlreadySet);
        }

        var isFile = type is IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5;
        var expiryDays = Math.Clamp(Options.Indicators.ExpiryDays, 1, 365);
        var submission = new IndicatorSubmission(
            Type: type,
            Value: request.TargetId,
            Title: $"{TitlePrefix}{type}",
            Description: $"{request.Reason}. Incident {request.IncidentArmId}. {RunMark(request)}"
                + (string.IsNullOrWhiteSpace(request.ApprovedBy) ? "" : $" Approved by {request.ApprovedBy}."),
            ExpiresAt: Time.GetUtcNow().AddDays(expiryDays),
            Remediate: isFile);

        var id = await defender.SubmitIndicatorAsync(submission, ct).ConfigureAwait(false);
        return ActionResult.Succeeded($"Block indicator {id} created, expires in {expiryDays} days.", id);
    }

    protected override bool CanFindOwnWork => true;

    // The description names this run, so it can't be somebody else's.
    protected override async Task<ActionResult?> FindOwnWorkAsync(ActionRequest request, CancellationToken ct) =>
        TryGetType(request, out var type)
        && await defender.FindIndicatorAsync(type, request.TargetId, ct).ConfigureAwait(false) is { } found
        && found.Description?.Contains(RunMark(request), StringComparison.Ordinal) == true
            ? ActionResult.Succeeded($"Block indicator {found.Id} created.", found.Id)
            : null;

    private static string RunMark(ActionRequest request) => $"Correlation {request.CorrelationId}.";

    protected override async Task<ActionResult> RollbackCoreAsync(ActionRecord record, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(record.ExternalId))
        {
            return ActionResult.Skipped("No indicator ID recorded, so there's nothing to delete.", GuardCodes.NotFound);
        }

        return await defender.DeleteIndicatorAsync(record.ExternalId, ct).ConfigureAwait(false)
            ? ActionResult.Succeeded($"Indicator {record.ExternalId} deleted.")
            : ActionResult.Succeeded($"Indicator {record.ExternalId} was already gone: it expired or somebody deleted it.");
    }

    // Deleting it again does no harm, and says whether it's still there.
    protected override async Task<ActionResult?> FindRollbackAsync(ActionRecord record, CancellationToken ct) =>
        await RollbackCoreAsync(record, ct).ConfigureAwait(false) is { Status: ActionStatus.Succeeded } gone ? gone : null;

    private static bool TryGetType(ActionRequest request, out IndicatorType type)
    {
        var raw = request.GetParameter(IndicatorTypeParameter);
        if (!string.IsNullOrEmpty(raw) && char.IsAsciiLetter(raw[0])
            && Enum.TryParse(raw, ignoreCase: true, out type) && Enum.IsDefined(type))
        {
            return true;
        }

        type = default;
        return false;
    }
}
