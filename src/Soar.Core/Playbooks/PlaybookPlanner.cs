using System.Globalization;
using Microsoft.Extensions.Options;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Devices;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Indicators;
using Soar.Core.Actions.Mailbox;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Playbooks;

/// <summary>What the planner needs besides the playbook and the incident.</summary>
/// <param name="ModeCap">The playbook's own mode for this client. The stricter of this and the client's mode applies.</param>
/// <param name="OverLimit">The playbook has run more often this hour than its limit, so nothing runs without a person.</param>
/// <param name="Given">Pretend facts, in a playbook's own tests.</param>
public sealed record PlanOptions(SoarMode? ModeCap = null, bool OverLimit = false, IReadOnlyDictionary<string, FactValue>? Given = null);

/// <summary>
/// Turns a JSON playbook and an enriched incident into the same <see cref="ResponsePlan"/> the C# playbooks make,
/// so everything after planning (approval, guards, DryRun, audit, write-back) is shared. Pure and synchronous.
///
/// The JSON chooses actions; it can't loosen the kit's rules. Here: actions that are always approval-gated stay
/// that way, an indicator without a threat intel match or an email Defender hasn't judged malicious goes to
/// approval, fan-out caps apply, and nothing closes an incident with a protected identity on it. The action
/// pipeline then checks guards and approval again, whatever was planned.
/// </summary>
public sealed class PlaybookPlanner(IOptionsMonitor<SoarOptions> options)
{
    private const int MaxReason = 500;

    public ResponsePlan Plan(PlaybookDefinition playbook, IncidentContext incident, PlanOptions plan)
    {
        ArgumentNullException.ThrowIfNull(playbook);
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(plan);

        var config = options.CurrentValue;
        var context = new FactContext(incident, config) { Given = plan.Given };
        var notes = incident.Enrichment?.Notes.ToList() ?? [];
        if (plan.OverLimit)
        {
            notes.Add($"This playbook has run more than {playbook.MaxRunsPerHour} times this hour, so every action needs approval. Check its trigger isn't too broad.");
        }

        var steps = new List<PlannedStep>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < playbook.Steps.Count; i++)
        {
            var step = playbook.Steps[i];
            foreach (var target in Targets(step, context, notes))
            {
                if (PlanOne(playbook, step, i + 1, target, plan, notes) is not { } planned)
                {
                    continue;
                }

                // The first matching step for a target wins, so "high risk: act; otherwise: ask" can be written as two steps.
                var identity = $"{planned.ActionName}|{planned.TargetId}|{string.Join('|', (planned.Parameters ?? new Dictionary<string, string>()).OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}={p.Value}"))}";
                if (seen.Add(identity))
                {
                    steps.Add(planned with { ModeCap = plan.ModeCap });
                }
            }
        }

        // Notes were still being added while cards were planned, so the cards get the finished list here.
        var distinct = notes.Distinct(StringComparer.Ordinal).ToList();
        steps = [.. DecisionEngine.ApplyFanOutCap(steps, distinct, config.FanOut).Select(s => s.ActionName == ActionNames.NotifyTeams ? WithNotes(s, distinct) : s)];

        // Quiet only when there's truly nothing to say: a skipped step or a lookup worth showing still gets a comment.
        var enrichmentNotes = incident.Enrichment?.Notes ?? [];
        var quiet = steps.Count == 0 && distinct.All(enrichmentNotes.Contains) && incident.Enrichment?.Lookups.Any(l => l.Samples.Count > 0) != true;
        return new ResponsePlan(playbook.Id, steps, distinct) { Quiet = quiet };
    }

    /// <summary>One thing a step acts on.</summary>
    private sealed record Target(
        TargetKind Kind, string Id, string? Label, FactContext Facts,
        IReadOnlyDictionary<string, string>? Parameters = null, string? AskBecause = null);

    private static PlannedStep? PlanOne(PlaybookDefinition playbook, PlaybookStep step, int number, Target target, PlanOptions plan, List<string> notes)
    {
        var askBecause = target.AskBecause;
        if (step.When is { } when)
        {
            // Closing is the one step where "any of them" would be unsafe: one low-risk user mustn't close an
            // incident that also has a high-risk one.
            var result = when.Evaluate(target.Facts, everyMustMatch: step.Do == ActionNames.CloseIncident);
            if (result.Verdict == Verdict.No)
            {
                return null;
            }

            if (result.Verdict == Verdict.Unknown)
            {
                var missing = $"{string.Join(", ", result.Missing)} isn't known" + (target.Label is null ? "" : $" for {target.Label}");
                if (step.IfUnknown == WhenUnknown.Skip)
                {
                    notes.Add($"Step {number} ({step.Do}) skipped: {missing}.");
                    return null;
                }

                askBecause = $"{missing}, so a person decides";
            }
        }

        PlaybookActions.TryGet(step.Do, out var action);
        var mode = action.NotifyOnly ? ActionMode.Notify
            : step.Approval == StepApproval.Required || !action.CanBeAutomatic || askBecause is not null || plan.OverLimit ? ActionMode.RequiresApproval
            : ActionMode.Auto;
        var reason = PlaybookText.Render(step.Because, target.Facts, MaxReason) + (askBecause is null ? "" : $" ({askBecause})");

        var parameters = new Dictionary<string, string>(target.Parameters ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        foreach (var (name, values) in step.With)
        {
            var parameter = action.Parameters.First(p => p.Name == name);
            parameters[name] = parameter.Template
                ? PlaybookText.Render(values[0], target.Facts, name == AddIncidentTaskAction.DescriptionParameter ? AddIncidentTaskAction.MaxDescription : 1000)
                : string.Join(',', values);
        }

        if (action.NotifyOnly)
        {
            parameters[NotifyTeamsAction.KindParameter] = nameof(NotifyKind.Playbook);
        }

        if (target.Label is { } label && !string.Equals(label, target.Id, StringComparison.OrdinalIgnoreCase))
        {
            // "summary" is what cards print next to an ID that means nothing to a person.
            parameters["summary"] = label;
        }

        return new PlannedStep(step.Do, target.Kind, target.Id, mode, reason, parameters.Count > 0 ? parameters : null);
    }

    private static PlannedStep WithNotes(PlannedStep step, List<string> notes) =>
        step with { Parameters = new Dictionary<string, string>(step.Parameters!, StringComparer.Ordinal) { [NotifyTeamsAction.NotesParameter] = NotifyTeamsAction.EncodeNotes(notes) } };

    private static List<Target> Targets(PlaybookStep step, FactContext context, List<string> notes)
    {
        var incident = context.Incident;
        var licences = context.Config.Licences;
        switch (step.Do)
        {
            case ActionNames.ConfirmCompromised when !licences.EntraIdP2:
                notes.Add("Marking users as compromised skipped: needs Entra ID P2.");
                return [];
            case ActionNames.BlockIndicator when licences.DefenderForEndpointPlan < 1:
                notes.Add("Indicator blocking skipped: needs Defender for Endpoint.");
                return [];
            case ActionNames.CloseIncident:
                return CloseTarget(context, notes);
            case ActionNames.SoftDeleteEmail:
                return Emails(context, notes);
        }

        if (step.To == PlaybookActions.Accounts)
        {
            return [.. context.Each(FactScope.User).Select(c => new Target(TargetKind.User, c.Account!.TargetId, c.Upn, c))];
        }

        if (step.To == PlaybookActions.UsersWhoClicked)
        {
            return UsersWhoClicked(context, notes);
        }

        if (step.To == PlaybookActions.UsersWhoOpened)
        {
            return UsersWhoOpened(context, notes);
        }

        if (step.To == PlaybookActions.Devices || step.To == PlaybookActions.Files)
        {
            return Devices(step, context, licences, notes);
        }

        if (step.To == PlaybookActions.Indicators)
        {
            return [.. context.Each(FactScope.Indicator).Select(c => Indicator(c))];
        }

        if (step.To == PlaybookActions.InboxRules)
        {
            return InboxRules(context, notes);
        }

        return step.To == PlaybookActions.AppConsents ? AppConsents(context, notes) : [new Target(TargetKind.Incident, incident.IncidentArmId, null, context)];
    }

    private static List<Target> CloseTarget(FactContext context, List<string> notes)
    {
        var involved = PlaybookFacts.Read("incident.involvesProtectedIdentity", context);
        if (involved.Known && involved.Items[0] == "false")
        {
            return [new Target(TargetKind.Incident, context.Incident.IncidentArmId, null, context)];
        }

        notes.Add("Not closing the incident: it involves a protected identity, or the check couldn't complete.");
        return [];
    }

    private static List<Target> UsersWhoClicked(FactContext context, List<string> notes)
    {
        if (context.Enrichment?.Email is not { ClicksChecked: true } email)
        {
            notes.Add("Who clicked couldn't be checked, so there's nobody to act on.");
            return [];
        }

        return [.. email.Clicks.Where(c => c.Reached && EntityValidator.IsUpn(c.UserPrincipalName))
            .Select(c => c.UserPrincipalName).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
            .Select(upn => new Target(TargetKind.User, upn, upn, context with { Account = new AccountEntity(upn, null) }))];
    }

    private static List<Target> UsersWhoOpened(FactContext context, List<string> notes)
    {
        if (context.Enrichment?.Email is not { } email || (!email.OpensChecked && email.Opened.Count == 0))
        {
            notes.Add("Who opened a flagged attachment couldn't be checked, so there's nobody to act on.");
            return [];
        }

        return [.. email.Opened.Select(o => o.UserPrincipalName).Where(EntityValidator.IsUpn).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
            .Select(upn => new Target(TargetKind.User, upn, upn, context with { Account = new AccountEntity(upn, null) }))];
    }

    private static List<Target> Devices(PlaybookStep step, FactContext context, LicenceOptions licences, List<string> notes)
    {
        if (licences.DefenderForEndpointPlan < 1)
        {
            notes.Add("Device steps skipped: they need Defender for Endpoint.");
            return [];
        }

        var files = context.Incident.Indicators.Where(i => i.Type == IndicatorType.FileSha1).Select(i => i.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (step.To == PlaybookActions.Files && files.Count == 0)
        {
            notes.Add("No file SHA-1 on the incident, so there's nothing to quarantine.");
            return [];
        }

        var targets = new List<Target>();
        foreach (var c in context.Each(FactScope.Device))
        {
            var label = PlaybookFacts.Read("device.name", c).Display;
            if (c.Host!.MachineId is not { } id)
            {
                notes.Add($"{label} has no Defender machine ID, so no device action on it.");
            }
            else if (step.To == PlaybookActions.Files)
            {
                targets.AddRange(files.Select(f => new Target(TargetKind.Device, id, label, c, new Dictionary<string, string> { [QuarantineFileAction.Sha1Parameter] = f })));
            }
            else
            {
                targets.Add(new(TargetKind.Device, id, label, c));
            }
        }

        return targets;
    }

    private static Target Indicator(FactContext context)
    {
        var indicator = context.Indicator!;
        var match = PlaybookFacts.Read("indicator.threatIntelMatch", context);
        var ask = match.Known && match.Items[0] == "true"
            ? BlockIndicatorAction.DefaultModeFor(indicator.Type) == ActionMode.Auto ? null : "blocking an IP or domain can hit something the business needs"
            : "no threat intelligence match";
        return new(TargetKind.Indicator, indicator.Value, null, context,
            new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = indicator.Type.ToString() }, ask);
    }

    // As in the built-in phishing playbook (DESIGN.md 7.1): copies of a malicious email inherit its verdict, mail that only
    // shares a link domain or an attachment with it doesn't, and a search that hit the cap isn't acted on without a person.
    private static List<Target> Emails(FactContext context, List<string> notes)
    {
        var incident = context.Incident;
        var email = incident.Enrichment?.Email;
        var reported = incident.MailMessages.Select(m => m.NetworkMessageId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var validCopies = (email?.Copies ?? [])
            .Where(c => EntityValidator.IsNetworkMessageId(c.NetworkMessageId) && EntityValidator.IsEmailAddress(c.Recipient))
            .ToList();
        var messages = incident.MailMessages
            .Concat(validCopies.Select(c => new MailMessageEntity(c.NetworkMessageId, c.Recipient, c.Sender, c.Subject, c.Threats, null))).ToList();
        var covered = EmailVerdict.Covers(incident);
        var loose = validCopies.GroupBy(c => c.NetworkMessageId, StringComparer.OrdinalIgnoreCase)
            .Where(g => !reported.Contains(g.Key) && !g.Any(c => c.SharesVerdict)).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var mailboxes = messages.GroupBy(m => m.NetworkMessageId, StringComparer.OrdinalIgnoreCase)
            .Sum(g => g.Select(m => m.Recipient).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        var maxCopies = Math.Max(1, context.Config.Phishing.MaxCopies);
        var overCap = email is { CopiesTruncated: true } || mailboxes > maxCopies;
        if (messages.Count > 0 && email is null)
        {
            notes.Add("The search for other copies didn't run, so only the reported emails are covered.");
        }

        var ask = covered.Count == 0 ? "Defender hasn't judged it malicious"
            : overCap ? string.Create(CultureInfo.InvariantCulture, $"more than {maxCopies} mailboxes") : null;
        return [.. messages.GroupBy(m => m.NetworkMessageId, StringComparer.OrdinalIgnoreCase).SelectMany(g => SoftDeleteEmailAction.ByFolder(g.Key, g.Select(m => m.Recipient), validCopies).Select(parameters => new Target(
            TargetKind.Email, g.Key.ToLowerInvariant(), g.First().Subject, context with { Mail = g.First() },
            parameters, ask ?? (loose.Contains(g.Key) ? "it only shares a link domain or an attachment with the reported email"
                : covered.Contains(g.Key) ? null : "Defender judged another email on this incident malicious, not this one"))))];
    }

    private static List<Target> InboxRules(FactContext context, List<string> notes)
    {
        if (!context.Ran(SourceNames.InboxRules))
        {
            notes.Add("Inbox rules couldn't be listed, so nothing was checked.");
            return [];
        }

        return [.. context.Each(FactScope.User).SelectMany(c => context.Enrichment!.InboxRules
            .Where(r => r.Suspicious
                && !string.IsNullOrWhiteSpace(r.RuleId)
                && !string.IsNullOrWhiteSpace(r.UserTarget)
                && string.Equals(r.UserTarget, c.Account!.TargetId, StringComparison.OrdinalIgnoreCase))
            .Select(r => new Target(TargetKind.User, r.UserTarget, $"{c.Upn ?? r.UserTarget}: \"{CardText.Name(r.DisplayName)}\", {r.Summary}", c,
                new Dictionary<string, string> { [DeleteInboxRuleAction.RuleIdParameter] = r.RuleId })))];
    }

    private static List<Target> AppConsents(FactContext context, List<string> notes)
    {
        if (!context.Ran(SourceNames.OAuthGrants))
        {
            notes.Add("App consents couldn't be listed, so nothing was checked.");
            return [];
        }

        return [.. context.Enrichment!.OAuthGrants
            .Where(g => !string.IsNullOrWhiteSpace(g.GrantId) && EntityValidator.IsGuid(g.PrincipalId) && g.HighRiskScopes.Count > 0)
            .Select(g => new Target(
            TargetKind.Grant, g.GrantId, $"{g.PrincipalUpn ?? g.PrincipalId}: {CardText.Name(g.AppName ?? g.AppId)} ({string.Join(' ', g.HighRiskScopes)})",
            context with { Account = new AccountEntity(g.PrincipalUpn, g.PrincipalId) },
            new Dictionary<string, string>
            {
                [RevokeOAuthGrantAction.PrincipalIdParameter] = g.PrincipalId!,
                [RevokeOAuthGrantAction.ClientIdParameter] = g.ClientServicePrincipalId,
                [RevokeOAuthGrantAction.ResourceIdParameter] = g.ResourceId,
                [RevokeOAuthGrantAction.ScopeParameter] = string.Join(' ', g.Scopes),
            }))];
    }

    /// <summary>Which enrichment sources a playbook can't do without: those behind its facts, targets and actions.</summary>
    public static IReadOnlySet<string> SourcesFor(PlaybookDefinition playbook)
    {
        ArgumentNullException.ThrowIfNull(playbook);
        var facts = playbook.Steps.SelectMany(s => (s.When?.Facts ?? [])
            .Concat(PlaybookText.Placeholders(s.Because))
            .Concat(s.With.Values.SelectMany(v => v).SelectMany(PlaybookText.Placeholders)));
        var sources = facts.Select(f => PlaybookFacts.TryGet(f, out var fact) ? fact.Source : null)
            .Concat(playbook.Steps.SelectMany(s => s.To.Sources))
            .Concat(playbook.Steps.SelectMany(s => PlaybookActions.TryGet(s.Do, out var a) ? a.Sources : []));
        return sources.OfType<string>().ToHashSet(StringComparer.Ordinal);
    }
}
