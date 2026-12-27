using System.Globalization;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Core.Workflow;

/// <summary>
/// Rules for a run that covers only some of an incident's alerts (DESIGN.md 5.7). Applied to every plan, whether it
/// came from C# or JSON, so neither can forget them.
/// </summary>
public static class PlanRules
{
    private const int MaxNames = 10;

    /// <param name="whole">The incident before it was narrowed to this run's alerts.</param>
    public static ResponsePlan ForFocus(ResponsePlan plan, AlertFocus? focus, bool followUp, IncidentContext whole, FanOutOptions caps)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(whole);
        ArgumentNullException.ThrowIfNull(caps);
        if (focus is null)
        {
            return plan;
        }

        var notes = new List<string>
        {
            focus.AlertNames.Count == 0 ? $"Sentinel counts {focus.OtherAlerts} alert(s) on this incident but listed none of them, so what each one is about isn't known."
            : $"This run is about {Quoted(focus.AlertNames)}" + (followUp ? ", added after this playbook first ran" : "") + $". The incident has {focus.OtherAlerts} other alert(s).",
        };
        if (focus.LeftOut.Count > 0)
        {
            notes.Add($"Left alone, because they're only on the other alerts: {Listed(focus.LeftOut)}.");
        }

        var (steps, labels) = (plan.Steps, plan.Labels);
        if (steps.Any(s => s.ActionName == ActionNames.CloseIncident))
        {
            // What's known about one alert says nothing about the others.
            steps = [.. steps.Where(s => s.ActionName != ActionNames.CloseIncident)];
            notes.Add("Not closing the incident: this run didn't look at all of its alerts.");
        }

        // The tag would read as a verdict on the whole incident.
        labels = [.. labels.Where(l => l != IncidentLabels.Clean)];

        if (!focus.EntitiesKnown && steps.Any(OnAnEntity))
        {
            steps = [.. steps.Select(s => OnAnEntity(s) && s.Mode == ActionMode.Auto ? s with { Mode = ActionMode.RequiresApproval } : s)];
            notes.Add("Which of these entities belong to this alert couldn't be checked, so every action on one needs approval. Check each target before approving.");
        }

        // The caps are for an incident, and the planner only saw this run's share of one. Without this, an incident that
        // gains one user at a time would never reach them.
        foreach (var (kind, name, count, cap) in new[]
        {
            (TargetKind.User, "users", whole.Accounts.Count, Math.Max(0, caps.MaxUsers)),
            (TargetKind.Device, "devices", whole.Hosts.Count, Math.Max(0, caps.MaxDevices)),
            (TargetKind.Indicator, "indicators", whole.Indicators.Count, Math.Max(0, caps.MaxIndicators)),
        })
        {
            if (count > cap && steps.Any(s => s.TargetKind == kind && s.Mode == ActionMode.Auto))
            {
                steps = [.. steps.Select(s => s.TargetKind == kind && s.Mode == ActionMode.Auto ? s with { Mode = ActionMode.RequiresApproval } : s)];
                notes.Add(string.Create(CultureInfo.InvariantCulture, $"The incident has {count} {name} in all, over the cap of {cap}, so every action on one needs approval."));
            }
        }

        return plan with { Steps = steps, Labels = labels, Notes = [.. notes, .. plan.Notes] };
    }

    private static bool OnAnEntity(PlannedStep step) => step.TargetKind != TargetKind.Incident;

    private static string Quoted(IReadOnlyList<string> names) => Listed([.. names.Select(n => $"\"{n}\"")]);

    private static string Listed(IReadOnlyList<string> items) =>
        string.Join(", ", items.Take(MaxNames)) + (items.Count > MaxNames ? $" and {items.Count - MaxNames} more" : "");
}
