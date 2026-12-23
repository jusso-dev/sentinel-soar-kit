using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.State;

namespace Soar.Core.Workflow;

/// <summary>Whether a playbook is for an incident, and which of its alerts are the reason.</summary>
/// <param name="Alerts">Empty when the incident lists no alerts, which means the run is about the whole incident.</param>
public sealed record AlertMatch(bool Applies, IReadOnlyList<IncidentAlert> Alerts)
{
    public static AlertMatch No { get; } = new(false, []);
}

/// <summary>One run to start, or to start again if it failed.</summary>
/// <param name="AlertIds">The alerts it's about. Null means the whole incident.</param>
/// <param name="FollowUp">Earlier runs of this playbook already dealt with other alerts on this incident.</param>
/// <param name="IsNew">False when these alerts were already given to this run, so it's only a check that it started.</param>
public sealed record RunStart(string InstanceId, IReadOnlyList<string>? AlertIds, bool FollowUp, bool IsNew);

/// <summary>
/// Decides which alerts a playbook is for, and which of those still need a run (DESIGN.md 5.7). Pure: the caller
/// reads the ledger.
/// </summary>
public static class AlertRouting
{
    private sealed record Scope(string[] Products, string[]? Names = null);

    private const string Mde = "Microsoft Defender for Endpoint";
    private const string Mdo = "Microsoft Defender for Office 365";
    private const string Mdca = "Microsoft Defender for Cloud Apps";
    private const string Mdi = "Microsoft Defender for Identity";
    private const string EntraIdProtection = "Microsoft Entra ID Protection";
    private const string AppGovernance = "App Governance";
    private const string Sentinel = "Microsoft Sentinel";

    private static readonly string[] Consent = ["consent", "oauth", "app governance"];

    /// <summary>
    /// What each built-in playbook handles. The products are the ones its automation rule fires on
    /// (infra/modules/sentinelAutomationRules.bicep). The names used to be a title condition on that rule, but
    /// Sentinel's stable API has no condition on an alert's name.
    /// </summary>
    private static readonly Dictionary<string, Scope[]> Scopes = new(StringComparer.Ordinal)
    {
        [PlaybookTypes.RespondUser] = [new([EntraIdProtection, Mdi, Mdca])],
        [PlaybookTypes.RespondDevice] = [new([Mde])],
        [PlaybookTypes.RespondEmail] = [new([Mdo], ["phish", "malware", "reported by user", "malicious url", "removed after delivery", "campaign"])],
        [PlaybookTypes.RespondInboxRule] = [new([Mdo, Mdca], ["inbox rule", "inbox manipulation", "forwarding"])],
        [PlaybookTypes.RespondOAuthConsent] = [new([AppGovernance]), new([Mdca], Consent), new([Sentinel], Consent)],
    };

    /// <summary>
    /// The alerts on this incident that a built-in playbook is for. When none are:
    /// <list type="bullet">
    /// <item>and none come from its products, someone pointed it at this incident on purpose (by hand, or with a rule
    /// of their own), so it takes the whole incident;</item>
    /// <item>and some do, the kit's rule fired on the product but the alert is about something else, so it doesn't run.</item>
    /// </list>
    /// </summary>
    public static AlertMatch ForBuiltIn(string playbook, IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        if (incident.Alerts.Count == 0 || !Scopes.TryGetValue(playbook, out var scopes))
        {
            return new(true, incident.Alerts);
        }

        var matching = incident.Alerts.Where(a => scopes.Any(s => IsFrom(a, s) && (s.Names is null || s.Names.Any(a.NameContains)))).ToList();
        if (matching.Count > 0)
        {
            return new(true, matching);
        }

        return incident.Alerts.Any(a => scopes.Any(s => s.Products[0] != Sentinel && IsFrom(a, s))) ? AlertMatch.No : new(true, incident.Alerts);
    }

    private static bool IsFrom(IncidentAlert alert, Scope scope) =>
        alert.ProductName is { } product && scope.Products.Any(p => ProductNames.Same(p, product));

    /// <summary>
    /// The runs to start for <paramref name="matching"/>: one for the alerts no run has had yet, and each earlier run
    /// again, which only does anything if it failed or never started.
    /// </summary>
    public static IReadOnlyList<RunStart> Plan(IncidentContext incident, string playbook, IReadOnlyList<IncidentAlert> matching, IReadOnlyList<HandledAlert> handled)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(matching);
        ArgumentNullException.ThrowIfNull(handled);
        if (matching.Count == 0)
        {
            return [new(IncidentWorkflow.InstanceIdFor(incident.IncidentArmId, playbook), null, FollowUp: false, IsNew: true)];
        }

        var ids = matching.Select(a => a.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var mine = handled.Where(h => h.Playbook == playbook && ids.Contains(h.AlertId)).ToList();
        var done = mine.Select(h => h.AlertId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var starts = mine.GroupBy(h => h.InstanceId, StringComparer.Ordinal)
            .Select(g => new RunStart(g.Key, [.. g.Select(h => h.AlertId).Distinct(StringComparer.OrdinalIgnoreCase)], FollowUp: false, IsNew: false)).ToList();

        var fresh = matching.Where(a => !done.Contains(a.Id)).Select(a => a.Id).ToList();
        if (fresh.Count > 0)
        {
            starts.Add(new(IncidentWorkflow.InstanceIdFor(incident.IncidentArmId, playbook, fresh), fresh, FollowUp: starts.Count > 0, IsNew: true));
        }

        return starts;
    }
}
