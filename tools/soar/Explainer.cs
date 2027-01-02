using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Soar.Core.Actions.Incidents;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

/// <summary>Says in plain English what a playbook does. Markdown, for the terminal and for pull requests.</summary>
internal static partial class Explainer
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
                var visibility = l.Show ? "" : " (sample rows aren't shown in comments)";
                sb.AppendLine(CultureInfo.InvariantCulture, $"- `{l.Name}`: a KQL query over the last {Hours(l.Lookback)} in {(l.Source == LookupSource.Defender ? "Defender Advanced Hunting" : "Sentinel")}{visibility}");
            }
        }

        sb.AppendLine().AppendLine("**Then**").AppendLine();
        for (var i = 0; i < p.Steps.Count; i++)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"{i + 1}. {Step(p.Steps[i])}");
        }

        var needs = Needs(p).ToList();
        if (needs.Count > 0)
        {
            sb.AppendLine().AppendLine("**Needs**").AppendLine();
            foreach (var line in needs)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- {line}");
            }
        }

        var safety = SafetyRules(p).ToList();
        if (safety.Count > 0)
        {
            sb.AppendLine().AppendLine("**Built-in safety rules**").AppendLine();
            foreach (var line in safety)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- {line}");
            }
        }

        sb.AppendLine().Append(CultureInfo.InvariantCulture, $"After {p.MaxRunsPerHour} runs in an hour, everything needs approval.");
        if (p.ApprovalTimeout is { } t)
        {
            sb.Append(CultureInfo.InvariantCulture, $" Approvers have {t.TotalMinutes:0} minutes.");
        }

        return sb.AppendLine().ToString();
    }

    /// <summary>Licences and enrichment data sources this playbook relies on.</summary>
    public static IEnumerable<string> Needs(PlaybookDefinition p)
    {
        ArgumentNullException.ThrowIfNull(p);
        var sources = PlaybookPlanner.SourcesFor(p);
        var facts = p.Steps.SelectMany(s => (s.When?.Facts ?? [])
            .Concat(PlaybookText.Placeholders(s.Because))
            .Concat(s.With.Values.SelectMany(v => v).SelectMany(PlaybookText.Placeholders)))
            .ToHashSet(StringComparer.Ordinal);
        var actions = p.Steps.Select(s => s.Do).ToHashSet(StringComparer.Ordinal);
        var targets = p.Steps.Select(s => s.To).ToHashSet();

        var licences = new List<string>();
        if (actions.Contains(ActionNames.ConfirmCompromised) || facts.Any(f => f.StartsWith("user.risk", StringComparison.Ordinal)))
        {
            licences.Add("Entra ID P2");
        }

        var needsMdeP2 = sources.Contains(SourceNames.Files)
            || facts.Contains("incident.usersWhoOpenedCount")
            || targets.Contains(PlaybookActions.UsersWhoOpened)
            || actions.Any(a => a is ActionNames.RestrictAppExecution or ActionNames.CollectPackage);
        var needsMdeP1 = sources.Contains(SourceNames.Devices)
            || actions.Any(a => a is ActionNames.IsolateDevice or ActionNames.RunAvScan or ActionNames.QuarantineFile or ActionNames.BlockIndicator);
        var needsMdoP2 = facts.Contains("incident.usersWhoClickedCount") || targets.Contains(PlaybookActions.UsersWhoClicked);
        var needsMdo = sources.Contains(SourceNames.Email) || actions.Contains(ActionNames.SoftDeleteEmail);
        var needsDefenderHunting = false;

        foreach (var lookup in p.Lookups.Where(l => l.Source == LookupSource.Defender))
        {
            var matched = false;
            if (DeviceTablePattern().IsMatch(lookup.Query))
            {
                needsMdeP2 = true;
                matched = true;
            }

            if (UrlClickTablePattern().IsMatch(lookup.Query))
            {
                needsMdoP2 = true;
                matched = true;
            }

            if (EmailTablePattern().IsMatch(lookup.Query))
            {
                needsMdo = true;
                matched = true;
            }

            if (!matched)
            {
                needsDefenderHunting = true;
            }
        }

        if (needsMdeP2)
        {
            licences.Add("Microsoft Defender for Endpoint (Plan 2)");
        }
        else if (needsMdeP1)
        {
            licences.Add("Microsoft Defender for Endpoint (Plan 1+)");
        }

        if (needsMdoP2)
        {
            licences.Add("Microsoft Defender for Office 365 (Plan 2)");
        }
        else if (needsMdo)
        {
            licences.Add("Microsoft Defender for Office 365");
        }

        if (needsDefenderHunting)
        {
            licences.Add("Microsoft Defender XDR Advanced Hunting (licence depends on queried tables)");
        }

        if (licences.Count > 0)
        {
            yield return $"Licences: {string.Join(", ", licences)}";
        }

        if (sources.Count > 0)
        {
            yield return $"Enrichment data: {string.Join(", ", sources.Order(StringComparer.Ordinal))}";
        }
    }

    /// <summary>Hard-coded safety rules and undo capabilities that apply to this playbook's steps.</summary>
    public static IEnumerable<string> SafetyRules(PlaybookDefinition p)
    {
        ArgumentNullException.ThrowIfNull(p);
        if (p.Steps.Any(s => s.To.Scope is FactScope.User or FactScope.Device))
        {
            yield return "Protected accounts and devices are never acted on, and fan-out caps apply.";
        }

        if (p.Steps.Any(s => s.Do == ActionNames.CloseIncident))
        {
            yield return "Never closes an incident involving a protected identity.";
        }

        if (p.Steps.Any(s => s.Do == ActionNames.BlockIndicator))
        {
            yield return "Indicator blocking runs automatically only for URLs or file hashes matching threat intelligence; IPs, domains and unmatched indicators always ask for approval, and allowlisted or shared-service targets are refused.";
        }

        if (p.Steps.Any(s => s.Do == ActionNames.SoftDeleteEmail))
        {
            yield return "Email soft-delete runs automatically only when Defender marks the email malicious; anything else asks for approval.";
        }

        var undoable = p.Steps.Select(s => s.Do)
            .Distinct(StringComparer.Ordinal)
            .Where(d => PlaybookActions.TryGet(d, out var a) && a.CanUndo)
            .ToList();
        if (undoable.Count > 0)
        {
            yield return $"Can undo via `respond-undo`: {string.Join(", ", undoable)}.";
        }

        var irreversible = p.Steps.Select(s => s.Do)
            .Distinct(StringComparer.Ordinal)
            .Where(d => d is ActionNames.DeleteInboxRule or ActionNames.QuarantineFile)
            .ToList();
        if (irreversible.Count > 0)
        {
            yield return $"Not automatically reversible: {string.Join(", ", irreversible)}.";
        }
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

    [GeneratedRegex(@"\bDevice[A-Za-z]+\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeviceTablePattern();

    [GeneratedRegex(@"\bUrlClickEvents\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlClickTablePattern();

    [GeneratedRegex(@"\bEmail(?:Events|UrlInfo|AttachmentInfo|PostDeliveryEvents)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmailTablePattern();
}
