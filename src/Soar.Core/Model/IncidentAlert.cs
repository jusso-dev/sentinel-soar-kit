using System.Text.Json.Serialization;

namespace Soar.Core.Model;

/// <summary>
/// One alert on an incident. Playbooks match on these, never on the incident's title: the Defender portal names
/// incidents itself, and renames them as alerts are added or incidents merge (DESIGN.md 5.7).
/// </summary>
/// <param name="Id">Sentinel's <c>systemAlertId</c>. Stays the same when the alert moves to another incident.</param>
/// <param name="Name">The alert's display name. An analytics rule can build this from the event, so it can vary.</param>
/// <param name="RuleName">The analytics rule that raised it. Null for alerts from Defender products.</param>
public sealed record IncidentAlert(string Id, string Name, string? RuleName = null, string? ProductName = null)
{
    public IReadOnlyList<string> Tactics { get; init; } = [];

    /// <summary>The alert's own severity. The incident's is the highest of all its alerts. Null when the payload has none.</summary>
    public IncidentSeverity? Severity { get; init; }

    /// <summary>Entra application IDs from the alert's custom details (quick win 7.9).</summary>
    public IReadOnlyList<string> AppIds { get; init; } = [];

    /// <summary>What to compare when asking "is this the same kind of alert?": the rule if there is one.</summary>
    [JsonIgnore]
    public string Kind => string.IsNullOrWhiteSpace(RuleName) ? Name : RuleName;

    /// <summary>The display name or the rule's name contains this text. Capitals don't matter.</summary>
    public bool NameContains(string text) =>
        Name.Contains(text, StringComparison.OrdinalIgnoreCase) || RuleName?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
}

/// <summary>
/// Set when a run is about some of an incident's alerts, not all of them. Null on
/// <see cref="IncidentContext.Focus"/> means the whole incident.
/// </summary>
/// <param name="AlertNames">The alerts this run is about.</param>
/// <param name="OtherAlerts">How many more the incident has.</param>
/// <param name="EntitiesKnown">
/// True when the incident's entities were narrowed to the ones on these alerts. False when that couldn't be checked:
/// every entity is still there, so nothing may act on one without a person.
/// </param>
/// <param name="LeftOut">Entities on the incident's other alerts only, which this run leaves alone.</param>
public sealed record AlertFocus(IReadOnlyList<string> AlertNames, int OtherAlerts, bool EntitiesKnown, IReadOnlyList<string> LeftOut)
{
    /// <summary>The highest severity of these alerts. Null when any of them doesn't say.</summary>
    public IncidentSeverity? Severity { get; init; }
}
