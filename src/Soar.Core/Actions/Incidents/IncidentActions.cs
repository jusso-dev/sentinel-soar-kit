using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Soar.Core.Abstractions;
using Soar.Core.Cards;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.State;
using Soar.Core.Validation;

namespace Soar.Core.Actions.Incidents;

/// <summary>
/// Closes the incident with a classification (DESIGN.md 7.1 clean path, 7.10 known benign). Target is the
/// incident ARM ID; parameters <c>classification</c> and <c>comment</c>. Auto by default; ApprovalOnly puts it on a card.
/// The plan never includes this for an incident with a protected identity.
/// </summary>
public sealed class CloseIncidentAction(ActionServices services, IIncidentWriter incidents) : ResponseActionBase(services)
{
    public const string ClassificationParameter = "classification";
    public const string CommentParameter = "comment";

    public override string Name => ActionNames.CloseIncident;
    public override ActionMode DefaultMode => ActionMode.Auto;
    public override TargetKind TargetKind => TargetKind.Incident;

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        Task.FromResult(
            !SentinelIncidentParser.IsIncidentArmId(request.TargetId) || !string.Equals(request.TargetId, request.IncidentArmId, StringComparison.OrdinalIgnoreCase)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "Can only close the incident being handled.")
            : !TryClassification(request, out _)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "Missing or unknown classification.")
            : GuardResult.Allow());

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        TryClassification(request, out var classification);
        var comment = request.GetParameter(CommentParameter) ?? request.Reason;
        if (request.Incident is not { } seen)
        {
            return ActionResult.Skipped("Not closed: what the incident looked like when this was decided isn't known.", GuardCodes.IncidentChanged);
        }

        // Defender can add an alert at any time, and an approval can take hours.
        var assessed = new AssessedIncident(Math.Max(seen.AlertCount ?? 0, seen.Alerts.Count), seen.Severity);
        return await incidents.CloseAsync(request.TargetId, classification, $"{IIncidentWriter.ClosedByKit}{comment}", assessed, ct).ConfigureAwait(false) is { } change
            ? ActionResult.Skipped($"Not closed: {change} Somebody needs to look at it.", GuardCodes.IncidentChanged)
            : ActionResult.Succeeded($"Incident closed as {classification}.");
    }

    private static bool TryClassification(ActionRequest request, out IncidentClassification value)
    {
        var raw = request.GetParameter(ClassificationParameter);
        if (!string.IsNullOrEmpty(raw) && char.IsAsciiLetter(raw[0])
            && Enum.TryParse(raw, ignoreCase: false, out value) && Enum.IsDefined(value))
        {
            return true;
        }

        value = default;
        return false;
    }
}

/// <summary>
/// Posts a Teams card (DESIGN.md 6.6, 7.3, 7.7, 7.8). Target is the incident ARM ID; parameters <c>kind</c>
/// (<see cref="NotifyKind"/>) and <c>priority</c>. Mode Notify: it changes nothing in the tenant, so it runs
/// in DryRun too and never waits for approval. Only Off stops it.
/// </summary>
public sealed class NotifyTeamsAction(ActionServices services, INotificationClient notifications) : ResponseActionBase(services)
{
    public const string KindParameter = "kind";
    public const string PriorityParameter = "priority";
    public const string NotesParameter = "notes";
    public const string MessageParameter = "message";
    public const string EmailToParameter = "emailTo";

    /// <summary>Set when an incident can have more than one card of this kind: the same value is only posted once.</summary>
    public const string OnceParameter = "once";

    public override string Name => ActionNames.NotifyTeams;
    public override ActionMode DefaultMode => ActionMode.Notify;
    public override TargetKind TargetKind => TargetKind.Incident;
    protected override bool ExecutesInDryRun => true;

    // Several playbooks, or several steps in one, can each post their own message on the same incident.
    protected override string IdempotencyTarget(ActionRequest request) =>
        request.GetParameter(KindParameter) switch
        {
            nameof(NotifyKind.Playbook) => $"{request.TargetId}|{nameof(NotifyKind.Playbook)}|{request.Playbook}|{request.GetParameter(MessageParameter)}",
            var kind when request.GetParameter(OnceParameter) is { } once => $"{request.TargetId}|{kind}|{request.Playbook}|{once}",
            var kind => $"{request.TargetId}|{kind}",
        };

    public override Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct) =>
        Task.FromResult(
            request.Incident is null || !string.Equals(request.TargetId, request.IncidentArmId, StringComparison.OrdinalIgnoreCase)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "Notify needs the incident being handled.")
            : !TryKind(request, out _)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "Missing or unknown notify kind.")
            : !EmailTo(request).All(EntityValidator.IsEmailAddress)
                ? GuardResult.Deny(GuardCodes.InvalidTarget, "An emailTo address isn't valid.")
            : GuardResult.Allow());

    private static string[] EmailTo(ActionRequest request) =>
        (request.GetParameter(EmailToParameter) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    protected override async Task<ActionResult> ExecuteCoreAsync(ActionRequest request, CancellationToken ct)
    {
        TryKind(request, out var kind);
        var notes = DecodeNotes(request.GetParameter(NotesParameter));
        var priority = string.Equals(request.GetParameter(PriorityParameter), "true", StringComparison.OrdinalIgnoreCase);
        var message = request.GetParameter(MessageParameter);
        var playbook = kind is NotifyKind.Severity or NotifyKind.BreakGlass or NotifyKind.PrivilegedRole ? null : request.Playbook;
        var card = SoarCards.Notify(request.Incident!, kind, notes, message, playbook, priority);
        // A mistyped on-call address is left out rather than stop the card, unlike one a playbook names.
        var onCall = priority ? (Options.OnCall?.EmailTo ?? []).Where(EntityValidator.IsEmailAddress) : [];
        string[] to = [.. EmailTo(request).Concat(onCall).Distinct(StringComparer.OrdinalIgnoreCase)];
        var email = to.Length == 0 ? null
            : new CardEmail(to, $"SOAR{(priority ? " PRIORITY" : "")}: {request.Incident!.Severity} incident: {CardText.Safe(request.Incident.Title, 150)}",
                // A playbook can email people outside the SOC, who don't need the kit's own notes or enrichment.
                SoarCards.NotifyHtml(request.Incident, message, playbook, SoarCards.NotifyHeading(request.Incident, kind, priority), kind == NotifyKind.Playbook ? null : notes, includeEnrichment: kind != NotifyKind.Playbook));
        // The email goes out even when Teams refuses the card. The card is then tried again on the next run, which can be
        // minutes away for days, so what was emailed is remembered on its own.
        var emailed = IdempotencyKey.Compute(request.IncidentArmId, Name + ":email", IdempotencyTarget(request));
        if (email is not null && await WasEmailedAsync(emailed, ct).ConfigureAwait(false))
        {
            email = null;
        }

        try
        {
            await notifications.PostCardAsync(card, priority, email, ct).ConfigureAwait(false);
        }
        catch (CardNotPostedException) when (email is not null)
        {
            await Idempotency.SetAsync(emailed, new DoneAction(ActionResult.Succeeded($"Emailed {to.Length}."), Time.GetUtcNow()), ct).ConfigureAwait(false);
            throw;
        }

        return ActionResult.Succeeded($"Teams card posted ({kind}{(priority ? ", priority" : "")}{(email is not null ? $", emailed {to.Length}" : "")}).");
    }

    private async Task<bool> WasEmailedAsync(string key, CancellationToken ct)
    {
        try
        {
            return await Idempotency.GetAsync(key, ct).ConfigureAwait(false) is not null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Twice is better than not at all.
            Logger.LogWarning(ex, "Couldn't check whether {Key} was already emailed", key);
            return false;
        }
    }

    private static bool TryKind(ActionRequest request, out NotifyKind value)
    {
        var raw = request.GetParameter(KindParameter);
        if (!string.IsNullOrEmpty(raw) && char.IsAsciiLetter(raw[0])
            && Enum.TryParse(raw, ignoreCase: false, out value) && Enum.IsDefined(value))
        {
            return true;
        }

        value = default;
        return false;
    }

    public static string EncodeNotes(IEnumerable<string> notes) => JsonSerializer.Serialize(notes.Take(10).ToArray());

    private static List<string> DecodeNotes(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return [];
        }

        try
        {
            return JsonNode.Parse(value, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) is JsonArray a
                ? [.. a.Select(n => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null).OfType<string>()]
                : [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
