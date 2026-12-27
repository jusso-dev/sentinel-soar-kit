using System.Globalization;
using System.Text;
using Soar.Core.Actions.Incidents;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>Says in plain English what a playbook does. Markdown, for the terminal and for pull requests.</summary>
internal static class Explainer
{
    public static string Explain(PlaybookDefinition p)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"**{p.Name}** (`{p.Id}`, owner {p.Owner})").AppendLine();
        sb.AppendLine(p.Description).AppendLine();
        sb.AppendLine("**Runs when** an incident is raised, or gains an alert, and it:").AppendLine();
        foreach (var line in Trigger(p.Trigger))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"- {line}");
        }

        if (p.Lookups.Count > 0)
        {
            sb.AppendLine().AppendLine("**Looks up**").AppendLine();
            foreach (var l in p.Lookups)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- `{l.Name}`: a KQL query over the last {Hours(l.Lookback)} in {(l.Source == LookupSource.Defender ? "Defender Advanced Hunting" : "Sentinel")}");
            }
        }

        sb.AppendLine().AppendLine("**Then**").AppendLine();
        for (var i = 0; i < p.Steps.Count; i++)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"{i + 1}. {Step(p.Steps[i])}");
        }

        sb.AppendLine().Append(CultureInfo.InvariantCulture, $"After {p.MaxRunsPerHour} runs in an hour, everything needs approval.");
        if (p.ApprovalTimeout is { } t)
        {
            sb.Append(CultureInfo.InvariantCulture, $" Approvers have {t.TotalMinutes:0} minutes.");
        }

        return sb.AppendLine().ToString();
    }

    public static IEnumerable<string> Trigger(PlaybookTrigger t)
    {
        if (t.EveryIncident)
        {
            yield return "is any incident at all";
        }

        if (t.AlertNameContains.Count > 0)
        {
            yield return $"has an alert with {Or(t.AlertNameContains.Select(Quote))} in its name";
        }

        if (t.Severity.Count > 0)
        {
            yield return $"is {Or(t.Severity.Select(s => s.ToString()))} severity";
        }

        if (t.Products.Count > 0)
        {
            yield return $"has an alert from {Or(t.Products)}";
        }

        if (t.Tactics.Count > 0)
        {
            yield return $"has an alert with the tactic {Or(t.Tactics)}";
        }

        if (t.MustHave.Count > 0)
        {
            yield return $"has {string.Join(" and ", t.MustHave.Select(e => e is "account" or "ip" or "app" or "email" ? $"an {e}" : $"a {e}"))} on it";
        }

        if (t.Tagged.Count > 0)
        {
            yield return $"is tagged {Or(t.Tagged.Select(Quote))}";
        }

        if (t.NotTagged.Count > 0)
        {
            yield return $"isn't tagged {Or(t.NotTagged.Select(Quote))}";
        }
    }

    public static string Step(PlaybookStep s)
    {
        var known = PlaybookActions.TryGet(s.Do, out var action);
        var how = known && action.NotifyOnly ? "" : s.Approval == StepApproval.Required ? "**After approval**: " : "**Automatically**: ";
        var verb = known ? action.Verb : s.Do;
        var what = $"{verb} {s.To.Phrase}{Settings(s)}";
        var when = s.When is null ? "" : $", if {Condition(s.When, top: true)}";
        var unknown = s.When is null ? "" : s.IfUnknown == WhenUnknown.Ask ? " If that can't be checked, ask." : " If that can't be checked, skip it.";
        return $"{how}{what}{when}.{unknown}";
    }

    private static string Settings(PlaybookStep s)
    {
        string? One(string name) => s.With.TryGetValue(name, out var v) && v.Count > 0 ? string.Join(", ", v) : null;
        return s.Do switch
        {
            ActionNames.NotifyTeams => $" saying {Quote(One(NotifyTeamsAction.MessageParameter) ?? "")}"
                + (string.Equals(One(NotifyTeamsAction.PriorityParameter), "true", StringComparison.OrdinalIgnoreCase) ? " in the priority channel" : "")
                + (One(NotifyTeamsAction.EmailToParameter) is { } to ? $", and email {to}" : ""),
            ActionNames.AddIncidentTask => $": {Quote(One(AddIncidentTaskAction.TitleParameter) ?? "")}",
            ActionNames.TagIncident => $" with {One(TagIncidentAction.TagsParameter)}",
            ActionNames.AssignIncident => $" to {One(AssignIncidentAction.OwnerParameter)}",
            ActionNames.SetIncidentSeverity => $" to {One(SetIncidentSeverityAction.SeverityParameter)}",
            ActionNames.CloseIncident => $" as {One(CloseIncidentAction.ClassificationParameter)}",
            _ => s.With.Count == 0 ? "" : $" ({string.Join(", ", s.With.OrderBy(w => w.Key, StringComparer.Ordinal).Select(w => $"{w.Key}: {string.Join(", ", w.Value)}"))})",
        };
    }

    public static string Condition(PlaybookCondition c, bool top = false) => c switch
    {
        FactCondition f => $"`{f.Fact}` {Operator(f)}",
        AllOfCondition a => Group(a.Conditions, " and ", top),
        AnyOfCondition o => Group(o.Conditions, " or ", top),
        NotCondition n => $"not ({Condition(n.Condition, top: true)})",
        _ => "?",
    };

    private static string Group(IReadOnlyList<PlaybookCondition> conditions, string joiner, bool top)
    {
        var text = string.Join(joiner, conditions.Select(c => Condition(c)));
        return top ? text : $"({text})";
    }

    private static string Operator(FactCondition f)
    {
        var values = Or(f.Values);
        return f.Operator switch
        {
            ConditionOperator.Is when f.Kind == FactKind.YesNo => f.Values.Count > 0 && string.Equals(f.Values[0], "true", StringComparison.OrdinalIgnoreCase) ? "is true" : "is false",
            ConditionOperator.Is => $"is {values}",
            ConditionOperator.IsNot => $"isn't {values}",
            ConditionOperator.Contains => $"contains {values}",
            ConditionOperator.DoesNotContain => $"doesn't contain {values}",
            ConditionOperator.AtLeast => $"is {values} or more",
            ConditionOperator.AtMost => $"is {values} or less",
            _ => values,
        };
    }

    private static string Hours(TimeSpan t) => t.TotalHours % 24 == 0 && t.TotalHours >= 48
        ? string.Create(CultureInfo.InvariantCulture, $"{t.TotalDays:0} days")
        : string.Create(CultureInfo.InvariantCulture, $"{t.TotalHours:0} {(Math.Abs(t.TotalHours - 1) < 0.001 ? "hour" : "hours")}");
    private static string Quote(string s) => $"\"{s}\"";

    internal static string Or(IEnumerable<string> values)
    {
        var all = values.ToList();
        return all.Count <= 1 ? string.Concat(all) : $"{string.Join(", ", all.Take(all.Count - 1))} or {all[^1]}";
    }
}
