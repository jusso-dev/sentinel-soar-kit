using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Soar.Core.Actions.Incidents;
using Soar.Core.Model;
using Soar.Core.Queries;
using Soar.Core.Validation;

namespace Soar.Core.Playbooks;

/// <summary>Something wrong with a playbook, in words its author can act on.</summary>
/// <param name="Where">For example <c>step 2 (disable-user), condition 1</c>.</param>
public sealed record PlaybookIssue(string Where, string Message, bool IsWarning = false)
{
    public override string ToString() => $"{(IsWarning ? "warning" : "error")}: {(Where.Length == 0 ? "" : Where + ": ")}{Message}";
}

public sealed record PlaybookReadResult(PlaybookDefinition? Playbook, IReadOnlyList<PlaybookIssue> Issues)
{
    public bool Valid => Playbook is not null;
    public IEnumerable<PlaybookIssue> Errors => Issues.Where(i => !i.IsWarning);
}

/// <summary>
/// Reads and checks a playbook. Strict: anything it doesn't recognise is an error, so a mistyped <c>when</c>, or a
/// setting from a newer release, can never be dropped silently and leave a step running without its condition.
/// CI, the builder's checks and the responder all use this one reader.
/// </summary>
public static partial class PlaybookReader
{
    public const int MaxSteps = 20;
    public const int MaxLookups = 5;
    private const int MaxDepth = 4;

    public static PlaybookReadResult Read(string json)
    {
        if (json is null)
        {
            return new(null, [new("", "This isn't valid JSON: the file is empty.")]);
        }

        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32, AllowDuplicateProperties = false });
            return Read(doc.RootElement);
        }
        catch (JsonException ex)
        {
            return new(null, [new("", $"This isn't valid JSON: {ex.Message}")]);
        }
    }

    public static PlaybookReadResult Read(JsonElement root)
    {
        var reader = new Run();
        var playbook = reader.Playbook(root);
        return new(reader.HasErrors ? null : playbook, reader.Issues);
    }

    [GeneratedRegex("^[a-z][a-z0-9]*(-[a-z0-9]+)*$", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();

    public static bool IsValidId(string? id) => id is { Length: > 0 and <= 50 } && IdPattern().IsMatch(id) && !PlaybookTypes.IsReserved(id);

    [GeneratedRegex("^[a-z][A-Za-z0-9]{0,29}$", RegexOptions.CultureInvariant)]
    private static partial Regex LookupName();

    [GeneratedRegex(@"\b(has|have|had|was|is|are)\s+(now\s+|already\s+)?(been\s+)?(signed out|isolated|disabled|blocked|quarantined|deleted|removed|revoked|contained)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ActionAlreadyDonePattern();

    /// <summary>MITRE ATT&amp;CK tactic names as Sentinel spells them.</summary>
    public static IReadOnlyList<string> Tactics { get; } =
    [
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion",
        "CredentialAccess", "Discovery", "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact", "PreAttack",
        "ImpairProcessControl", "InhibitResponseFunction",
    ];

    /// <summary>The nearest name, if one is close enough to be a likely typo.</summary>
    public static string? Nearest(string value, IEnumerable<string> names)
    {
        var best = names.Select(n => (Name: n, Distance: Distance(value.ToUpperInvariant(), n.ToUpperInvariant()))).OrderBy(x => x.Distance).FirstOrDefault();
        return best.Name is not null && best.Distance <= Math.Max(2, value.Length / 3) ? best.Name : null;
    }

    private static int Distance(string a, string b)
    {
        var row = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var previous = row[0];
            row[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                (previous, row[j]) = (row[j], Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), previous + (a[i - 1] == b[j - 1] ? 0 : 1)));
            }
        }

        return row[b.Length];
    }

    private sealed class Run
    {
        private readonly List<PlaybookIssue> _issues = [];
        private HashSet<string> _lookups = new(StringComparer.Ordinal);

        public IReadOnlyList<PlaybookIssue> Issues => _issues;
        public bool HasErrors => _issues.Any(i => !i.IsWarning);

        private void Error(string where, string message) => _issues.Add(new(where, message));
        private void Warn(string where, string message) => _issues.Add(new(where, message, true));

        public PlaybookDefinition? Playbook(JsonElement root)
        {
            if (!Object(root, "", "A playbook", ["$schema", "id", "name", "description", "owner", "trigger", "lookups", "steps", "limits", "tests"]))
            {
                return null;
            }

            var id = Text(root, "id", "", required: true, max: 50);
            if (id.Length > 0 && !IdPattern().IsMatch(id))
            {
                Error("id", $"\"{id}\" must be lower-case words joined with hyphens, for example \"impossible-travel\".");
            }
            else if (id.Length > 0 && PlaybookTypes.IsReserved(id))
            {
                Error("id", $"\"{id}\" is a name the kit uses itself. Pick another; IDs can't start with \"respond-\".");
            }

            var name = Text(root, "name", "", required: true, max: 100);
            var description = Text(root, "description", "", required: true, max: 1000);
            var owner = Text(root, "owner", "", required: true, max: 200);

            var trigger = root.TryGetProperty("trigger", out var t) ? Trigger(t) : null;
            if (trigger is null && !root.TryGetProperty("trigger", out _))
            {
                Error("", "\"trigger\" is missing. It says which incidents the playbook runs for.");
            }

            var lookups = Items(root, "lookups", "").Select((l, i) => Lookup(l, $"lookup {i + 1}")).OfType<PlaybookLookup>().ToList();
            if (lookups.Count > MaxLookups)
            {
                Error("lookups", $"At most {MaxLookups} lookups.");
            }

            foreach (var twice in lookups.GroupBy(l => l.Name, StringComparer.Ordinal).Where(g => g.Count() > 1))
            {
                Error("lookups", $"Two lookups are called \"{twice.Key}\".");
            }

            _lookups = [.. lookups.Select(l => l.Name)];

            var indexedSteps = Items(root, "steps", "").Select((s, i) => (Number: i + 1, Step: Step(s, i + 1, name)))
                .Where(x => x.Step is not null)
                .Select(x => (x.Number, Step: x.Step!))
                .ToList();
            var steps = indexedSteps.Select(x => x.Step).ToList();
            if (!root.TryGetProperty("steps", out var rawSteps) || rawSteps.ValueKind != JsonValueKind.Array || rawSteps.GetArrayLength() == 0)
            {
                Error("steps", "Add at least one step.");
            }
            else if (rawSteps.GetArrayLength() > MaxSteps)
            {
                Error("steps", $"At most {MaxSteps} steps. Split it into two playbooks.");
            }

            var (maxRuns, approvalTimeout) = Limits(root);
            var tests = Items(root, "tests", "").Select((x, i) => Test(x, $"test {i + 1}", steps)).OfType<PlaybookTest>().ToList();

            foreach (var unused in lookups.Where(l => !l.Show && !UsesLookup(steps, l.Name)))
            {
                Warn($"lookup {unused.Name}", "Nothing uses this lookup and it isn't shown, so it does nothing.");
            }

            if (trigger is not null)
            {
                CheckMustHave(trigger, steps);
                CheckEveryIncidentAutomatic(trigger, indexedSteps);
            }

            CheckShadowedSteps(indexedSteps);

            return trigger is null ? null : new PlaybookDefinition
            {
                Id = id,
                Name = name,
                Description = description,
                Owner = owner,
                Trigger = trigger,
                Lookups = lookups,
                Steps = steps,
                MaxRunsPerHour = maxRuns,
                ApprovalTimeout = approvalTimeout,
                Tests = tests,
            };
        }

        private static bool UsesLookup(IEnumerable<PlaybookStep> steps, string name) =>
            steps.Any(s => (s.When?.Facts ?? []).Concat(s.With.Values.SelectMany(v => v).Append(s.Because).SelectMany(PlaybookText.Placeholders))
                .Any(f => f.StartsWith($"{PlaybookFact.LookupPrefix}{name}.", StringComparison.Ordinal)));

        private void CheckMustHave(PlaybookTrigger trigger, List<PlaybookStep> steps)
        {
            if (trigger.EveryIncident)
            {
                return;
            }

            var entitySteps = steps.Where(s => s.To != PlaybookActions.Incident).ToList();
            if (entitySteps.Count == 0 || entitySteps.Any(s => MustHaveCovers(trigger.MustHave, s.To)))
            {
                return;
            }

            var target = entitySteps[0].To;
            var needed = NeededEntitiesPhrase(target);
            Warn("trigger", $"Steps act on {target.Name}, but \"mustHave\" doesn't require {needed}. Add it so this only runs when there's something to act on.");
        }

        private static bool MustHaveCovers(IReadOnlyList<string> mustHave, PlaybookTarget target)
        {
            if (target == PlaybookActions.Accounts || target == PlaybookActions.InboxRules || target == PlaybookActions.AppConsents)
            {
                return mustHave.Contains("account", StringComparer.Ordinal);
            }

            if (target == PlaybookActions.Devices)
            {
                return mustHave.Contains("device", StringComparer.Ordinal);
            }

            if (target == PlaybookActions.Files)
            {
                return mustHave.Contains("device", StringComparer.Ordinal) && mustHave.Contains("file", StringComparer.Ordinal);
            }

            if (target == PlaybookActions.Emails || target == PlaybookActions.UsersWhoClicked || target == PlaybookActions.UsersWhoOpened)
            {
                return mustHave.Contains("email", StringComparer.Ordinal);
            }

            if (target == PlaybookActions.Indicators)
            {
                return mustHave.Any(e => e is "ip" or "domain" or "url" or "file");
            }

            return true;
        }

        private static string NeededEntitiesPhrase(PlaybookTarget target)
        {
            if (target == PlaybookActions.Accounts || target == PlaybookActions.InboxRules || target == PlaybookActions.AppConsents)
            {
                return "\"account\"";
            }

            if (target == PlaybookActions.Devices)
            {
                return "\"device\"";
            }

            if (target == PlaybookActions.Files)
            {
                return "\"device\" and \"file\"";
            }

            if (target == PlaybookActions.Emails || target == PlaybookActions.UsersWhoClicked || target == PlaybookActions.UsersWhoOpened)
            {
                return "\"email\"";
            }

            return "\"ip\", \"domain\", \"url\" or \"file\"";
        }

        private void CheckEveryIncidentAutomatic(PlaybookTrigger trigger, List<(int Number, PlaybookStep Step)> indexedSteps)
        {
            if (!trigger.EveryIncident)
            {
                return;
            }

            foreach (var (number, step) in indexedSteps)
            {
                if (step.When is null
                    && step.Approval == StepApproval.Automatic
                    && PlaybookActions.TryGet(step.Do, out var action)
                    && !action.NotifyOnly
                    && (step.To.Scope != FactScope.Incident || step.Do == ActionNames.CloseIncident))
                {
                    Warn($"step {number} ({step.Do})", $"This runs {step.Do} automatically on every incident with no \"when\" condition. Add a condition, require approval, or narrow the trigger.");
                }
            }
        }

        private void CheckShadowedSteps(List<(int Number, PlaybookStep Step)> indexedSteps)
        {
            var unconditional = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var (number, step) in indexedSteps)
            {
                var key = StepSignature(step);
                if (unconditional.TryGetValue(key, out var earlier))
                {
                    Warn($"step {number} ({step.Do})", step.When is not null
                        ? $"This will never run because step {earlier} already runs {step.Do} on {step.To.Name} unconditionally (the first matching step wins). Put the conditional step first or remove the duplicate."
                        : $"This duplicates step {earlier} ({step.Do} on {step.To.Name}) and will never run (the first matching step wins). Remove the duplicate.");
                    continue;
                }

                if (step.When is null)
                {
                    unconditional[key] = number;
                }
            }
        }

        private static string StepSignature(PlaybookStep step) =>
            $"{step.Do}|{step.To.Name}|{string.Join('|', step.With.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}={string.Join(',', p.Value)}"))}";

        private PlaybookTrigger? Trigger(JsonElement e)
        {
            const string where = "trigger";
            if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("titleContains", out _))
            {
                Error(where, "Use \"alertNameContains\" instead of \"titleContains\". Defender renames incidents, so a title can't be relied on. The name of the alert doesn't change.");
                return null;
            }

            if (!Object(e, where, "\"trigger\"", ["everyIncident", "alertNameContains", "severity", "products", "tactics", "mustHave", "tagged", "notTagged"]))
            {
                return null;
            }

            var every = Bool(e, "everyIncident", where) ?? false;
            var names = Strings(e, "alertNameContains", where);
            foreach (var shortText in names.Where(x => x.Trim().Length < 3))
            {
                Error(where, $"alertNameContains \"{shortText}\" is too short to be safe. Use at least 3 characters.");
            }

            CheckAlertNamePhrases(names, where);

            var products = Strings(e, "products", where);
            foreach (var p in products.Where(p => !ProductNames.Current.Any(c => ProductNames.Same(c, p))))
            {
                Warn(where, $"\"{p}\" isn't a product name the kit knows, so check it matches the incident exactly.{DidYouMean(p, ProductNames.Current)}");
            }

            var tactics = Strings(e, "tactics", where);
            foreach (var x in tactics.Where(x => !Tactics.Contains(x, StringComparer.OrdinalIgnoreCase)))
            {
                Error(where, $"\"{x}\" isn't a MITRE tactic Sentinel uses.{DidYouMean(x, Tactics)}");
            }

            var mustHave = Strings(e, "mustHave", where);
            foreach (var x in mustHave.Where(x => !PlaybookTrigger.EntityNames.Contains(x, StringComparer.Ordinal)))
            {
                Error(where, $"mustHave \"{x}\" isn't something an incident can have. Use {List(PlaybookTrigger.EntityNames)}.");
            }

            var trigger = new PlaybookTrigger
            {
                EveryIncident = every,
                AlertNameContains = names,
                Severity = Severities(e, "severity", where),
                Products = products,
                Tactics = tactics,
                MustHave = mustHave,
                Tagged = Strings(e, "tagged", where),
                NotTagged = Strings(e, "notTagged", where),
            };

            foreach (var tag in trigger.Tagged.Where(x => trigger.NotTagged.Contains(x, StringComparer.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                Warn(where, $"\"{tag}\" is in both tagged and notTagged, so incidents with that tag will never match.");
            }

            var narrowed = trigger.AlertNameContains.Count + trigger.Severity.Count + trigger.Products.Count + trigger.Tactics.Count + trigger.MustHave.Count + trigger.Tagged.Count > 0;
            if (!every && !narrowed)
            {
                Error(where, "This would run on every incident. Say which ones you want, or set \"everyIncident\": true if you mean it.");
            }
            else if (every && narrowed)
            {
                Error(where, "\"everyIncident\" is true but other conditions narrow it down. Remove one or the other.");
            }

            return trigger;
        }

        private void CheckAlertNamePhrases(List<string> names, string where)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var unique = new List<string>();
            foreach (var phrase in names)
            {
                if (phrase.Trim().Length < 3)
                {
                    continue;
                }

                if (!seen.Add(phrase))
                {
                    Warn(where, $"alertNameContains lists \"{phrase}\" more than once.");
                }
                else
                {
                    unique.Add(phrase);
                }
            }

            for (var i = 0; i < unique.Count; i++)
            {
                var phrase = unique[i];
                var shorter = unique.Where((other, j) => j != i && phrase.Contains(other, StringComparison.OrdinalIgnoreCase))
                    .OrderBy(other => other.Length)
                    .FirstOrDefault();
                if (shorter is not null)
                {
                    Warn(where, $"alertNameContains \"{phrase}\" is already covered by \"{shorter}\".");
                }
            }
        }

        private PlaybookLookup? Lookup(JsonElement e, string where)
        {
            if (!Object(e, where, "A lookup", ["name", "source", "query", "lookbackHours", "show"]))
            {
                return null;
            }

            var name = Text(e, "name", where, required: true, max: 30);
            if (name.Length > 0 && !LookupName().IsMatch(name))
            {
                Error(where, $"The name \"{name}\" must start with a lower-case letter and have only letters and numbers, for example \"failedSignIns\".");
            }

            var source = Choice(e, "source", where, ["defender", "sentinel"], required: true);
            var query = Query(e, where);
            foreach (var problem in LookupQuery.Check(query))
            {
                Error(where, problem);
            }

            var hours = Integer(e, "lookbackHours", where, 1, 720) ?? 24;
            return new(name, source == "defender" ? LookupSource.Defender : LookupSource.Sentinel, query, TimeSpan.FromHours(hours), Bool(e, "show", where) ?? true);
        }

        /// <summary>The query can be one string, or a list of lines so it stays readable in JSON.</summary>
        private string Query(JsonElement e, string where)
        {
            if (e.TryGetProperty("query", out var q) && q.ValueKind == JsonValueKind.Array)
            {
                var joined = string.Join('\n', Strings(e, "query", where));
                if (string.IsNullOrWhiteSpace(joined))
                {
                    Error(where, "\"query\" is empty.");
                }

                return joined;
            }

            return Text(e, "query", where, required: true, max: LookupQuery.MaxLength);
        }

        private PlaybookStep? Step(JsonElement e, int number, string playbookName)
        {
            var where = $"step {number}";
            if (!Object(e, where, "A step", ["do", "to", "when", "approval", "ifUnknown", "because", "with"]))
            {
                return null;
            }

            var name = Text(e, "do", where, required: true, max: 50);
            if (name.Length == 0)
            {
                return null;
            }

            where = $"step {number} ({name})";
            if (!PlaybookActions.TryGet(name, out var action))
            {
                Error(where, $"There's no action called \"{name}\".{DidYouMean(name, PlaybookActions.All.Select(a => a.Name))} If it's from a newer release of the kit, update this client first.");
                return null;
            }

            var toName = Choice(e, "to", where, [.. action.Targets.Select(t => t.Name)], required: false) ?? action.Targets[0].Name;
            var target = action.Targets.FirstOrDefault(t => t.Name == toName) ?? action.Targets[0];

            var approvalText = Choice(e, "approval", where, ["automatic", "required"], required: false);
            if (approvalText == "automatic" && !action.CanBeAutomatic)
            {
                Error(where, $"{name} always needs a person to approve it, because it's disruptive. Set \"approval\" to \"required\", or leave it out.");
            }

            if (approvalText == "required" && action.NotifyOnly)
            {
                Error(where, $"{name} changes nothing, so it never waits for approval. Leave \"approval\" out.");
            }

            var approval = approvalText is "automatic" || (approvalText is null && action.CanBeAutomatic) ? StepApproval.Automatic : StepApproval.Required;
            var unknownText = Choice(e, "ifUnknown", where, ["skip", "ask"], required: false);
            if (unknownText == "ask" && action.NotifyOnly)
            {
                Error(where, $"{name} never waits for approval, so \"ifUnknown\" can't be \"ask\".");
            }

            PlaybookCondition? when = null;
            if (e.TryGetProperty("when", out var w))
            {
                when = Conditions(w, $"{where}, when", 1);
                CheckScopes(when, target, where);
                CheckContradictoryConditions(when, target, $"{where}, when");
                if (when?.Facts.Contains("incident.title") == true)
                {
                    Warn(where, "Defender renames incidents, so this can stop matching. Use incident.alertNames.");
                }
            }

            if (unknownText is not null && when is null)
            {
                Warn(where, "\"ifUnknown\" does nothing without a \"when\".");
            }

            var because = Text(e, "because", where, required: false, max: 500);
            CheckPlaceholders(because, $"{where}, because");

            return new(name, target, when, approval, unknownText == "ask" ? WhenUnknown.Ask : WhenUnknown.Skip,
                because.Length > 0 ? because : playbookName, With(e, action, where));
        }

        private void CheckScopes(PlaybookCondition? when, PlaybookTarget target, string where)
        {
            if (target != PlaybookActions.UsersWhoClicked && target != PlaybookActions.UsersWhoOpened)
            {
                return;
            }

            foreach (var fact in when?.Facts.Where(f => PlaybookFacts.TryGet(f, out var d) && d.Scope == FactScope.User && d.Source is not null).Distinct() ?? [])
            {
                Error(where, $"{fact} is only looked up for accounts on the incident, not for {target.Name}.");
            }
        }

        private void CheckContradictoryConditions(PlaybookCondition? condition, PlaybookTarget target, string where)
        {
            switch (condition)
            {
                case AllOfCondition all:
                    var conjuncts = new List<PlaybookCondition>();
                    CollectAllOf(all, conjuncts);
                    CheckAllOfContradictions(conjuncts.OfType<FactCondition>(), target, where);
                    foreach (var inner in conjuncts.Where(c => c is not FactCondition))
                    {
                        CheckContradictoryConditions(inner, target, where);
                    }

                    break;
                case AnyOfCondition any:
                    foreach (var inner in any.Conditions)
                    {
                        CheckContradictoryConditions(inner, target, where);
                    }

                    break;
                case NotCondition not:
                    CheckContradictoryConditions(not.Condition, target, where);
                    break;
            }
        }

        private static void CollectAllOf(AllOfCondition all, List<PlaybookCondition> output)
        {
            foreach (var inner in all.Conditions)
            {
                if (inner is AllOfCondition nested)
                {
                    CollectAllOf(nested, output);
                }
                else
                {
                    output.Add(inner);
                }
            }
        }

        private void CheckAllOfContradictions(IEnumerable<FactCondition> conditions, PlaybookTarget target, string where)
        {
            var singleValued = conditions.Where(c =>
                c.Kind != FactKind.List
                && (c.Scope == FactScope.Incident || c.Scope == target.Scope)
                && (!PlaybookFacts.TryParseLookup(c.Fact, out _, out var column) || column == PlaybookFacts.RowsField));

            foreach (var group in singleValued.GroupBy(c => c.Fact, StringComparer.Ordinal))
            {
                var list = group.ToList();
                if (list.Count < 2)
                {
                    continue;
                }

                var kind = list[0].Kind;
                var levels = list[0].Levels;
                double? maxMinNumber = null;
                string? maxMinNumberText = null;
                double? minMaxNumber = null;
                string? minMaxNumberText = null;
                int? maxMinLevel = null;
                int? minMaxLevel = null;

                foreach (var c in list)
                {
                    if (c.Operator is not (ConditionOperator.AtLeast or ConditionOperator.AtMost) || c.Values.Count != 1)
                    {
                        continue;
                    }

                    if (kind == FactKind.Number && FactCondition.TryNumber(c.Values[0], out var num))
                    {
                        if (c.Operator == ConditionOperator.AtLeast && (maxMinNumber is null || num > maxMinNumber))
                        {
                            maxMinNumber = num;
                            maxMinNumberText = c.Values[0];
                        }
                        else if (c.Operator == ConditionOperator.AtMost && (minMaxNumber is null || num < minMaxNumber))
                        {
                            minMaxNumber = num;
                            minMaxNumberText = c.Values[0];
                        }
                    }
                    else if (kind == FactKind.Level && LevelIndex(levels, c.Values[0]) is { } idx)
                    {
                        if (c.Operator == ConditionOperator.AtLeast && (maxMinLevel is null || idx > maxMinLevel))
                        {
                            maxMinLevel = idx;
                        }
                        else if (c.Operator == ConditionOperator.AtMost && (minMaxLevel is null || idx < minMaxLevel))
                        {
                            minMaxLevel = idx;
                        }
                    }
                }

                if (maxMinNumber is not null && minMaxNumber is not null && maxMinNumber > minMaxNumber)
                {
                    Warn(where, $"Conditions on {group.Key} can never both be true (at least {maxMinNumberText} and at most {minMaxNumberText}).");
                    continue;
                }

                if (maxMinLevel is not null && minMaxLevel is not null && maxMinLevel > minMaxLevel)
                {
                    Warn(where, $"Conditions on {group.Key} can never both be true (at least {levels[maxMinLevel.Value]} and at most {levels[minMaxLevel.Value]}).");
                    continue;
                }

                var isConditions = list.Where(c => c.Operator == ConditionOperator.Is).ToList();
                if (isConditions.Count == 0)
                {
                    continue;
                }

                var isNotValues = list.Where(c => c.Operator == ConditionOperator.IsNot).SelectMany(c => c.Values).ToList();
                var anySatisfiable = isConditions[0].Values.Any(candidate =>
                    isConditions.Skip(1).All(other => other.Values.Any(v => SameFactValue(candidate, v)))
                    && !isNotValues.Any(v => SameFactValue(candidate, v))
                    && (kind != FactKind.Number || !FactCondition.TryNumber(candidate, out var n) || ((maxMinNumber is null || n >= maxMinNumber) && (minMaxNumber is null || n <= minMaxNumber)))
                    && (kind != FactKind.Level || LevelIndex(levels, candidate) is not { } li || ((maxMinLevel is null || li >= maxMinLevel) && (minMaxLevel is null || li <= minMaxLevel))));

                if (!anySatisfiable)
                {
                    Warn(where, $"Conditions on {group.Key} contradict each other, so they can never all be true.");
                }
            }
        }

        private static int? LevelIndex(IReadOnlyList<string> levels, string value)
        {
            for (var i = 0; i < levels.Count; i++)
            {
                if (string.Equals(levels[i], value, StringComparison.OrdinalIgnoreCase))
                {
                    return i;
                }
            }

            return null;
        }

        private static bool SameFactValue(string a, string b) =>
            decimal.TryParse(a, NumberStyles.Float, CultureInfo.InvariantCulture, out var da)
            && decimal.TryParse(b, NumberStyles.Float, CultureInfo.InvariantCulture, out var db)
                ? da == db
                : FactCondition.TryNumber(a, out var na) && FactCondition.TryNumber(b, out var nb)
                    ? na == nb
                    : string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

        private Dictionary<string, IReadOnlyList<string>> With(JsonElement e, PlaybookAction action, string where)
        {
            var values = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
            var present = e.TryGetProperty("with", out var with);
            if (present && !Object(with, $"{where}, with", "\"with\"", [.. action.Parameters.Select(p => p.Name)], action.Parameters.Count == 0 ? $"{action.Name} has no settings." : null))
            {
                return values;
            }

            foreach (var p in action.Parameters)
            {
                var at = $"{where}, {p.Name}";
                if (!present || !with.TryGetProperty(p.Name, out _))
                {
                    if (p.Required)
                    {
                        Error(where, $"\"with\" needs \"{p.Name}\": {p.Description}");
                    }

                    continue;
                }

                switch (p.Kind)
                {
                    case ParameterKind.YesNo:
                        if (Bool(with, p.Name, at) is { } flag)
                        {
                            values[p.Name] = [flag ? "true" : "false"];
                        }

                        break;
                    case ParameterKind.Choice:
                        if (Choice(with, p.Name, at, p.Choices!, required: false) is { } choice)
                        {
                            values[p.Name] = [choice];
                        }

                        break;
                    case ParameterKind.List:
                        values[p.Name] = Strings(with, p.Name, at);
                        break;
                    default:
                        var text = Text(with, p.Name, at, p.Required, max: p.Name == AddIncidentTaskAction.DescriptionParameter ? AddIncidentTaskAction.MaxDescription : 1000);
                        values[p.Name] = [text];
                        if (p.Template)
                        {
                            CheckPlaceholders(text, at);
                        }
                        else if (PlaybookText.Placeholders(text).Any())
                        {
                            Error(at, "Placeholders like {{user.name}} don't work here.");
                        }

                        break;
                }
            }

            foreach (var address in values.GetValueOrDefault(NotifyTeamsAction.EmailToParameter) ?? [])
            {
                if (!EntityValidator.IsEmailAddress(address))
                {
                    Error(where, $"emailTo \"{address}\" isn't an email address.");
                }
            }

            if (action.Name == ActionNames.NotifyTeams
                && values.TryGetValue(NotifyTeamsAction.MessageParameter, out var message)
                && message.Count > 0
                && ActionAlreadyDonePattern().IsMatch(message[0]))
            {
                Warn($"{where}, message", "A Teams card is sent even in DryRun, before approval, or when a target is protected. Don't say an action has already been taken; point analysts to the incident comment or approval card instead.");
            }

            foreach (var tag in values.GetValueOrDefault(TagIncidentAction.TagsParameter) ?? [])
            {
                if (!TagIncidentAction.IsAllowedTag(tag))
                {
                    Error(where, $"The tag \"{tag}\" isn't allowed. Tags can't start with \"soar-\" (the kit steers itself with those) or contain a comma.");
                }
            }

            if (action.Name == ActionNames.AssignIncident && values.TryGetValue(AssignIncidentAction.OwnerParameter, out var owner) && owner[0].Length > 0 && !EntityValidator.IsUserTarget(owner[0]))
            {
                Error(where, $"owner \"{owner[0]}\" must be a sign-in name (name@domain) or an Entra object ID.");
            }

            return values;
        }

        private void CheckPlaceholders(string text, string where)
        {
            foreach (var name in PlaybookText.Placeholders(text))
            {
                CheckFactName(name, where);
            }
        }

        private bool CheckFactName(string name, string where)
        {
            if (PlaybookFacts.TryParseLookup(name, out var lookup, out _))
            {
                if (_lookups.Contains(lookup))
                {
                    return true;
                }

                Error(where, $"{name}: there's no lookup called \"{lookup}\".{DidYouMean(lookup, _lookups)}");
                return false;
            }

            if (PlaybookFacts.TryGet(name, out _))
            {
                return true;
            }

            Error(where, $"There's no fact called \"{name}\".{DidYouMean(name, PlaybookFacts.All.Select(f => f.Name))}");
            return false;
        }

        /// <summary><c>when</c> is one condition, or a list that must all be true.</summary>
        private PlaybookCondition? Conditions(JsonElement e, string where, int depth)
        {
            if (depth > MaxDepth)
            {
                Error(where, "These conditions are nested too deeply. Split the step into two.");
                return null;
            }

            if (e.ValueKind != JsonValueKind.Array)
            {
                return Condition(e, where, depth);
            }

            if (e.GetArrayLength() == 0)
            {
                Error(where, "This list of conditions is empty. Remove it if the step should always run.");
                return null;
            }

            var all = e.EnumerateArray().Select((c, i) => Condition(c, $"{where} condition {i + 1}", depth)).OfType<PlaybookCondition>().ToList();
            return all.Count == 1 ? all[0] : new AllOfCondition(all);
        }

        private static readonly string[] ConditionKinds = ["fact", "anyOf", "allOf", "not"];

        private static readonly (string Name, ConditionOperator Operator)[] Operators =
        [
            ("is", ConditionOperator.Is), ("isNot", ConditionOperator.IsNot), ("contains", ConditionOperator.Contains),
            ("doesNotContain", ConditionOperator.DoesNotContain), ("atLeast", ConditionOperator.AtLeast), ("atMost", ConditionOperator.AtMost),
        ];

        private PlaybookCondition? Condition(JsonElement e, string where, int depth)
        {
            if (!Object(e, where, "A condition", ["fact", "anyOf", "allOf", "not", .. Operators.Select(o => o.Name)]))
            {
                return null;
            }

            var kinds = ConditionKinds.Where(k => e.TryGetProperty(k, out _)).ToList();
            if (kinds.Count != 1)
            {
                Error(where, kinds.Count == 0 ? "A condition needs \"fact\", \"anyOf\", \"allOf\" or \"not\"." : $"Use only one of {List(kinds)} in a condition.");
                return null;
            }

            var ops = Operators.Where(o => e.TryGetProperty(o.Name, out _)).ToList();
            if (kinds[0] != "fact")
            {
                if (ops.Count > 0)
                {
                    Error(where, $"\"{ops[0].Name}\" goes next to a \"fact\", not next to \"{kinds[0]}\".");
                    return null;
                }

                var inner = e.GetProperty(kinds[0]);
                if (kinds[0] == "not")
                {
                    return Conditions(inner, $"{where}, not", depth + 1) is { } negated ? new NotCondition(negated) : null;
                }

                if (inner.ValueKind != JsonValueKind.Array)
                {
                    Error(where, $"\"{kinds[0]}\" must be a list of conditions in [square brackets].");
                    return null;
                }

                var list = Conditions(inner, $"{where}, {kinds[0]}", depth + 1);
                return kinds[0] == "anyOf" && list is AllOfCondition all ? new AnyOfCondition(all.Conditions) : list;
            }

            var name = Text(e, "fact", where, required: true, max: 100);
            if (name.Length == 0 || !CheckFactName(name, where))
            {
                return null;
            }

            if (ops.Count != 1)
            {
                Error(where, ops.Count == 0 ? $"Say what {name} should be, with {List(Operators.Select(o => o.Name))}." : $"Use only one of {List(ops.Select(o => o.Name))}. Add a second condition for the other.");
                return null;
            }

            var isLookup = PlaybookFacts.TryParseLookup(name, out _, out var field);
            var (kind, scope, levels) = isLookup
                ? (field == PlaybookFacts.RowsField ? FactKind.Number : FactKind.Text, FactScope.Incident, (IReadOnlyList<string>)[])
                : PlaybookFacts.TryGet(name, out var fact) ? (fact.Kind, fact.Scope, fact.Levels) : default;
            var values = Values(e.GetProperty(ops[0].Name), $"{where}, {ops[0].Name}");
            return values is not null && CheckOperator(name, kind, levels, ops[0], values, where, isLookup)
                ? new FactCondition(name, kind, scope, levels, ops[0].Operator, values)
                : null;
        }

        private bool CheckOperator(string name, FactKind kind, IReadOnlyList<string> levels, (string Name, ConditionOperator Operator) op, List<string> values, string where, bool isLookup)
        {
            var before = _issues.Count;
            switch (op.Operator)
            {
                case ConditionOperator.Is or ConditionOperator.IsNot when kind == FactKind.List:
                    Error(where, $"{name} is a list, so use \"{(op.Operator == ConditionOperator.Is ? "contains" : "doesNotContain")}\" instead of \"{op.Name}\".");
                    break;
                case ConditionOperator.Contains or ConditionOperator.DoesNotContain when kind is not (FactKind.List or FactKind.Text):
                    Error(where, $"\"{op.Name}\" works on text and lists. For {name} use \"is\"{(kind == FactKind.YesNo ? "" : ", \"atLeast\" or \"atMost\"")}.");
                    break;
                case ConditionOperator.AtLeast or ConditionOperator.AtMost when kind is not (FactKind.Number or FactKind.Level) && !isLookup:
                    Error(where, $"\"{op.Name}\" works on numbers and levels, and {name} is neither.");
                    break;
                case ConditionOperator.AtLeast or ConditionOperator.AtMost when values.Count != 1:
                    Error(where, $"\"{op.Name}\" takes one value.");
                    break;
            }

            foreach (var v in values)
            {
                if (string.IsNullOrWhiteSpace(v))
                {
                    // Every text contains the empty one, so "contains" would be true for everybody.
                    Error(where, $"One of the values for {name} is empty. Remove it.");
                }
                else if (kind == FactKind.YesNo && v is not ("true" or "false"))
                {
                    Error(where, $"{name} is yes or no, so compare it with true or false (no quotes), not \"{v}\".");
                }
                else if ((kind == FactKind.Number || op.Operator is ConditionOperator.AtLeast or ConditionOperator.AtMost && kind != FactKind.Level) && !FactIsNumber(v))
                {
                    Error(where, $"{name} is a number, not \"{v}\".");
                }
                else if (kind == FactKind.Level && !levels.Contains(v, StringComparer.OrdinalIgnoreCase))
                {
                    Error(where, $"{name} is one of {List(levels)}, not \"{v}\".");
                }
                else if (isLookup && kind == FactKind.Number && FactCondition.TryNumber(v, out var rows) && rows > LookupQuery.MaxRows)
                {
                    Error(where, $"Rows are only counted up to {LookupQuery.MaxRows}, so {name} can't be compared with {v}. Count them in the query with summarize, and check that column.");
                }
                else if (name == "indicator.type" && v is not ("ip" or "domain" or "url" or "file"))
                {
                    Error(where, $"indicator.type is one of ip, domain, url or file, not \"{v}\".");
                }
            }

            return _issues.Count == before;
        }

        private static bool FactIsNumber(string v) => FactCondition.TryNumber(v, out _);

        private (int MaxRuns, TimeSpan? ApprovalTimeout) Limits(JsonElement root)
        {
            if (!root.TryGetProperty("limits", out var e) || !Object(e, "limits", "\"limits\"", ["maxRunsPerHour", "approvalMinutes"]))
            {
                return (PlaybookDefinition.DefaultMaxRunsPerHour, null);
            }

            return (Integer(e, "maxRunsPerHour", "limits", 1, 500) ?? PlaybookDefinition.DefaultMaxRunsPerHour,
                Integer(e, "approvalMinutes", "limits", 5, 1440) is { } m ? TimeSpan.FromMinutes(m) : null);
        }

        private PlaybookTest? Test(JsonElement e, string where, List<PlaybookStep> steps)
        {
            if (!Object(e, where, "A test", ["name", "incident", "given", "expect"]))
            {
                return null;
            }

            var name = Text(e, "name", where, required: true, max: 150);
            where = name.Length > 0 ? $"{where} (\"{name}\")" : where;

            string? sample = null;
            PlaybookTestIncident? incident = null;
            if (!e.TryGetProperty("incident", out var i))
            {
                Error(where, "\"incident\" is missing. Describe one, or name a sample from tests/fixtures/incidents.");
            }
            else if (i.ValueKind == JsonValueKind.String)
            {
                sample = Text(e, "incident", where, required: true, max: 200);
            }
            else
            {
                incident = TestIncident(i, $"{where}, incident");
            }

            var given = new Dictionary<string, FactValue>(StringComparer.Ordinal);
            if (e.TryGetProperty("given", out var g))
            {
                if (g.ValueKind != JsonValueKind.Object)
                {
                    Error(where, "\"given\" must be facts and values, for example { \"user.riskLevel\": \"high\" }.");
                }
                else
                {
                    foreach (var p in g.EnumerateObject().Where(p => CheckFactName(p.Name, $"{where}, given")))
                    {
                        given[p.Name] = p.Value.ValueKind == JsonValueKind.Null ? FactValue.Unknown : new(true, Values(p.Value, $"{where}, given {p.Name}") ?? []);
                    }
                }
            }

            if (!e.TryGetProperty("expect", out var x))
            {
                Error(where, "\"expect\" is missing. Say what should happen.");
                return null;
            }

            if (!Object(x, $"{where}, expect", "\"expect\"", ["runs", "automatic", "approval"]))
            {
                return null;
            }

            var runs = Bool(x, "runs", where) ?? true;
            var automatic = Strings(x, "automatic", $"{where}, expect");
            var approval = Strings(x, "approval", $"{where}, expect");
            foreach (var action in automatic.Concat(approval).Where(a => !steps.Any(s => s.Do == a)))
            {
                Error(where, $"It expects \"{action}\", but no step does that.{DidYouMean(action, steps.Select(s => s.Do))}");
            }

            if (!runs && automatic.Count + approval.Count > 0)
            {
                Error(where, "\"runs\" is false, so nothing can happen. Remove the expected actions.");
            }

            return new(name, sample, incident, given, runs, automatic, approval);
        }

        private PlaybookTestIncident? TestIncident(JsonElement e, string where)
        {
            if (!Object(e, where, "A test incident", ["alertName", "severity", "products", "tactics", "tags", "accounts", "devices", "ips", "domains", "urls", "files", "emails"]))
            {
                return null;
            }

            List<string> Valid(string property, Func<string?, bool> valid, string what)
            {
                var values = Strings(e, property, where);
                foreach (var bad in values.Where(v => !valid(v)))
                {
                    Error(where, $"{property}: \"{bad}\" isn't {what}.");
                }

                return values;
            }

            var severity = Choice(e, "severity", where, PlaybookFacts.Severities, required: false);
            return new PlaybookTestIncident
            {
                AlertName = Text(e, "alertName", where, required: true, max: 300),
                Severity = severity is null ? IncidentSeverity.Medium : Enum.Parse<IncidentSeverity>(severity),
                Products = Strings(e, "products", where),
                Tactics = Strings(e, "tactics", where),
                Tags = Strings(e, "tags", where),
                Accounts = Valid("accounts", EntityValidator.IsUpn, "a sign-in name like alice@contoso.com"),
                Devices = Valid("devices", v => EntityValidator.IsDomain(v)
                    || (v is { Length: > 0 and <= 15 } && char.IsAsciiLetterOrDigit(v[0]) && char.IsAsciiLetterOrDigit(v[^1]) && v.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')), "a device name"),
                Ips = Valid("ips", EntityValidator.IsIpAddress, "an IP address"),
                Domains = Valid("domains", EntityValidator.IsDomain, "a domain"),
                Urls = Valid("urls", EntityValidator.IsUrl, "a URL"),
                Files = Valid("files", v => EntityValidator.IsSha1(v) || EntityValidator.IsSha256(v), "a SHA-1 or SHA-256 hash"),
                Emails = [.. Items(e, "emails", where).Select((m, n) => TestEmail(m, $"{where}, email {n + 1}")).OfType<PlaybookTestEmail>()],
            };
        }

        private PlaybookTestEmail? TestEmail(JsonElement e, string where) =>
            Object(e, where, "An email", ["from", "to", "subject", "verdict"])
                ? new(Text(e, "from", where, true, 256), Text(e, "to", where, true, 256), Text(e, "subject", where, false, 256), Strings(e, "verdict", where))
                : null;

        // ----- JSON helpers. Each reports what's wrong and returns something harmless. -----

        private bool Object(JsonElement e, string where, string what, string[] allowed, string? noneAllowed = null)
        {
            if (e.ValueKind != JsonValueKind.Object)
            {
                Error(where, $"{what} must be an object in {{curly brackets}}.");
                return false;
            }

            foreach (var p in e.EnumerateObject().Where(p => !allowed.Contains(p.Name, StringComparer.Ordinal)))
            {
                Error(where, $"\"{p.Name}\" isn't a setting here.{(noneAllowed is not null ? " " + noneAllowed : DidYouMean(p.Name, allowed))}");
            }

            return true;
        }

        private string Text(JsonElement e, string property, string where, bool required, int max)
        {
            if (!e.TryGetProperty(property, out var v))
            {
                if (required)
                {
                    Error(where, $"\"{property}\" is missing.");
                }

                return "";
            }

            if (v.ValueKind != JsonValueKind.String)
            {
                Error(where, $"\"{property}\" must be text in quotes.");
                return "";
            }

            var text = v.GetString()!.Trim();
            if (required && text.Length == 0)
            {
                Error(where, $"\"{property}\" is empty.");
            }
            else if (text.Length > max)
            {
                Error(where, $"\"{property}\" is {text.Length} characters. The most is {max}.");
            }

            return text;
        }

        private List<string> Strings(JsonElement e, string property, string where)
        {
            var values = new List<string>();
            foreach (var item in Items(e, property, where))
            {
                if (item.ValueKind != JsonValueKind.String || (property != "query" && string.IsNullOrWhiteSpace(item.GetString())))
                {
                    Error(where, $"Everything in \"{property}\" must be text in quotes, and not empty.");
                    continue;
                }

                if (property != "query")
                {
                    CheckVisible(item.GetString()!, where, property);
                }

                values.Add(item.GetString()!);
            }

            return values;
        }

        private List<JsonElement> Items(JsonElement e, string property, string where)
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(property, out var v))
            {
                return [];
            }

            if (v.ValueKind == JsonValueKind.Array)
            {
                return [.. v.EnumerateArray()];
            }

            Error(where, $"\"{property}\" must be a list in [square brackets].");
            return [];
        }

        private List<IncidentSeverity> Severities(JsonElement e, string property, string where)
        {
            var result = new List<IncidentSeverity>();
            foreach (var s in Strings(e, property, where))
            {
                if (PlaybookFacts.Severities.FirstOrDefault(x => x.Equals(s, StringComparison.OrdinalIgnoreCase)) is { } match)
                {
                    result.Add(Enum.Parse<IncidentSeverity>(match));
                }
                else
                {
                    Error(where, $"severity is {List(PlaybookFacts.Severities)}, not \"{s}\".");
                }
            }

            return result;
        }

        private string? Choice(JsonElement e, string property, string where, IReadOnlyList<string> choices, bool required)
        {
            if (!e.TryGetProperty(property, out _))
            {
                if (required)
                {
                    Error(where, $"\"{property}\" is missing. Use {List(choices)}.");
                }

                return null;
            }

            var text = Text(e, property, where, required: true, max: 100);
            if (choices.FirstOrDefault(c => c.Equals(text, StringComparison.OrdinalIgnoreCase)) is { } match)
            {
                return match;
            }

            if (text.Length > 0)
            {
                Error(where, $"\"{property}\" can't be \"{text}\". Use {List(choices)}.");
            }

            return null;
        }

        private bool? Bool(JsonElement e, string property, string where)
        {
            if (!e.TryGetProperty(property, out var v))
            {
                return null;
            }

            if (v.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                return v.GetBoolean();
            }

            Error(where, $"\"{property}\" must be true or false, without quotes.");
            return null;
        }

        private int? Integer(JsonElement e, string property, string where, int min, int max)
        {
            if (!e.TryGetProperty(property, out var v))
            {
                return null;
            }

            if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) && i >= min && i <= max)
            {
                return i;
            }

            Error(where, $"\"{property}\" must be a whole number from {min} to {max}.");
            return null;
        }

        /// <summary>One value, or a list of them, as text.</summary>
        private List<string>? Values(JsonElement e, string where)
        {
            static string? One(JsonElement v) => v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                JsonValueKind.Number => v.TryGetDecimal(out var dec) ? dec.ToString(CultureInfo.InvariantCulture)
                    : v.TryGetDouble(out var d) && double.IsFinite(d) ? d.ToString(CultureInfo.InvariantCulture) : null,
                _ => null,
            };

            var values = (e.ValueKind == JsonValueKind.Array ? e.EnumerateArray().Select(One) : [One(e)]).ToList();
            if (values.Contains(null))
            {
                Error(where, "Use text, a number, true or false, or a list of them.");
                return null;
            }

            if (values.Count == 0 && !where.Contains("given", StringComparison.Ordinal))
            {
                Error(where, "This list is empty.");
                return null;
            }

            foreach (var value in values.OfType<string>())
            {
                CheckVisible(value, where, null);
            }

            return [.. values.OfType<string>()];
        }

        /// <summary>For text that has to match something. A character nobody sees would keep it from ever matching.</summary>
        private void CheckVisible(string text, string where, string? property)
        {
            if (InvisibleText.FindInName(text) is { } odd)
            {
                Error(where, $"{(property is null ? "" : property + " ")}\"{text}\" has an invisible character in it ({odd}), so it would never match. Type it again instead of pasting it.");
            }
        }

        private static string List(IEnumerable<string> names)
        {
            var all = names.ToList();
            return all.Count <= 1 ? string.Concat(all) : $"{string.Join(", ", all.Take(all.Count - 1))} or {all[^1]}";
        }

        private static string DidYouMean(string value, IEnumerable<string> names) => Nearest(value, names) is { } n ? $" Did you mean \"{n}\"?" : "";
    }
}
