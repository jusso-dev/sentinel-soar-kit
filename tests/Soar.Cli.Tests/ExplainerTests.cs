using Soar.Core.Actions.Devices;
using Soar.Core.Actions.Incidents;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli.Tests;

public sealed class ExplainerTests
{
    [Fact]
    public void Explain_renders_all_sections_including_lookups_hours_days_and_approval_timeout()
    {
        var def = new PlaybookDefinition
        {
            Id = "full-example",
            Name = "Full example",
            Description = "Explains every section.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger
            {
                EveryIncident = false,
                AlertNameContains = ["impossible travel", "token theft"],
                Severity = [IncidentSeverity.Medium, IncidentSeverity.High],
                Products = ["Microsoft Entra ID Protection"],
                Tactics = ["InitialAccess", "CredentialAccess"],
                MustHave = ["account", "device", "ip", "url", "app", "email"],
                Tagged = ["vip", "tier1"],
                NotTagged = ["ignore"],
            },
            Lookups =
            [
                new("oneHour", LookupSource.Sentinel, "SigninLogs", TimeSpan.FromHours(1), true),
                new("sixHours", LookupSource.Defender, "DeviceEvents", TimeSpan.FromHours(6), true),
                new("threeDays", LookupSource.Sentinel, "AuditLogs", TimeSpan.FromDays(3), false),
            ],
            Steps =
            [
                new(ActionNames.NotifyTeams, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "notify",
                    new Dictionary<string, IReadOnlyList<string>>
                    {
                        [NotifyTeamsAction.MessageParameter] = ["Heads up"],
                        [NotifyTeamsAction.PriorityParameter] = ["true"],
                        [NotifyTeamsAction.EmailToParameter] = ["soc@example.org"],
                    }),
                new(ActionNames.AddIncidentTask, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "task",
                    new Dictionary<string, IReadOnlyList<string>> { [AddIncidentTaskAction.TitleParameter] = ["Call user"] }),
                new(ActionNames.TagIncident, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "tag",
                    new Dictionary<string, IReadOnlyList<string>> { [TagIncidentAction.TagsParameter] = ["vip", "escalated"] }),
                new(ActionNames.AssignIncident, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "assign",
                    new Dictionary<string, IReadOnlyList<string>> { [AssignIncidentAction.OwnerParameter] = ["soc@example.org"] }),
                new(ActionNames.SetIncidentSeverity, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "sev",
                    new Dictionary<string, IReadOnlyList<string>> { [SetIncidentSeverityAction.SeverityParameter] = ["High"] }),
                new(ActionNames.CloseIncident, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "close",
                    new Dictionary<string, IReadOnlyList<string>> { [CloseIncidentAction.ClassificationParameter] = ["BenignPositive"] }),
                new(ActionNames.IsolateDevice, PlaybookActions.Devices, null, StepApproval.Required, WhenUnknown.Skip, "isolate",
                    new Dictionary<string, IReadOnlyList<string>> { [IsolateDeviceAction.IsolationTypeParameter] = ["Selective"] }),
            ],
            MaxRunsPerHour = 40,
            ApprovalTimeout = TimeSpan.FromMinutes(20),
        };

        var md = Explainer.Explain(def);
        Assert.Contains("**Full example** (`full-example`, owner SecOps)", md, StringComparison.Ordinal);
        Assert.Contains("\"impossible travel\" or \"token theft\"", md, StringComparison.Ordinal);
        Assert.Contains("Medium or High severity", md, StringComparison.Ordinal);
        Assert.Contains("Microsoft Entra ID Protection", md, StringComparison.Ordinal);
        Assert.Contains("InitialAccess or CredentialAccess", md, StringComparison.Ordinal);
        Assert.Contains("an account and a device and an ip and a url and an app and an email", md, StringComparison.Ordinal);
        Assert.Contains("is tagged \"vip\" or \"tier1\"", md, StringComparison.Ordinal);
        Assert.Contains("isn't tagged \"ignore\"", md, StringComparison.Ordinal);
        Assert.Contains("`oneHour`: a KQL query over the last 1 hour in Sentinel", md, StringComparison.Ordinal);
        Assert.Contains("`sixHours`: a KQL query over the last 6 hours in Defender Advanced Hunting", md, StringComparison.Ordinal);
        Assert.Contains("`threeDays`: a KQL query over the last 3 days in Sentinel", md, StringComparison.Ordinal);
        Assert.Contains("saying \"Heads up\" in the priority channel, and email soc@example.org", md, StringComparison.Ordinal);
        Assert.Contains(": \"Call user\"", md, StringComparison.Ordinal);
        Assert.Contains("with vip, escalated", md, StringComparison.Ordinal);
        Assert.Contains("to soc@example.org", md, StringComparison.Ordinal);
        Assert.Contains("to High", md, StringComparison.Ordinal);
        Assert.Contains("as BenignPositive", md, StringComparison.Ordinal);
        Assert.Contains("**After approval**: Isolate every device on the incident (isolationType: Selective).", md, StringComparison.Ordinal);
        Assert.Contains("After 40 runs in an hour, everything needs approval. Approvers have 20 minutes.", md, StringComparison.Ordinal);
    }

    [Fact]
    public void Trigger_handles_every_incident()
    {
        var lines = Explainer.Trigger(new PlaybookTrigger { EveryIncident = true }).ToList();
        Assert.Equal(["is any incident at all"], lines);
    }

    [Fact]
    public void Condition_renders_all_operators_groups_and_negation()
    {
        var isTrue = new FactCondition("user.isAdmin", FactKind.YesNo, FactScope.User, [], ConditionOperator.Is, ["true"]);
        var isFalse = new FactCondition("user.enabled", FactKind.YesNo, FactScope.User, [], ConditionOperator.Is, ["false"]);
        var isText = new FactCondition("user.department", FactKind.Text, FactScope.User, [], ConditionOperator.Is, ["Finance", "Legal", "HR"]);
        var isNot = new FactCondition("user.riskLevel", FactKind.Level, FactScope.User, PlaybookFacts.RiskLevels, ConditionOperator.IsNot, ["none"]);
        var contains = new FactCondition("user.jobTitle", FactKind.Text, FactScope.User, [], ConditionOperator.Contains, ["Chief"]);
        var notContains = new FactCondition("device.os", FactKind.Text, FactScope.Device, [], ConditionOperator.DoesNotContain, ["Server"]);
        var atLeast = new FactCondition("signIns.count", FactKind.Number, FactScope.User, [], ConditionOperator.AtLeast, ["5"]);
        var atMost = new FactCondition("incident.relatedCount", FactKind.Number, FactScope.Incident, [], ConditionOperator.AtMost, ["0"]);

        Assert.Equal("`user.isAdmin` is true", Explainer.Condition(isTrue));
        Assert.Equal("`user.enabled` is false", Explainer.Condition(isFalse));
        Assert.Equal("`user.department` is Finance, Legal or HR", Explainer.Condition(isText));
        Assert.Equal("`user.riskLevel` isn't none", Explainer.Condition(isNot));
        Assert.Equal("`user.jobTitle` contains Chief", Explainer.Condition(contains));
        Assert.Equal("`device.os` doesn't contain Server", Explainer.Condition(notContains));
        Assert.Equal("`signIns.count` is 5 or more", Explainer.Condition(atLeast));
        Assert.Equal("`incident.relatedCount` is 0 or less", Explainer.Condition(atMost));

        var nested = new AllOfCondition([isTrue, new AnyOfCondition([atLeast, new NotCondition(notContains)])]);
        Assert.Equal(
            "`user.isAdmin` is true and (`signIns.count` is 5 or more or not (`device.os` doesn't contain Server))",
            Explainer.Condition(nested, top: true));
        Assert.StartsWith("(", Explainer.Condition(nested, top: false), StringComparison.Ordinal);
    }

    [Fact]
    public void Step_and_operator_handle_defensive_edge_cases_without_throwing()
    {
        var unknownActionStep = new PlaybookStep(
            "future-action",
            PlaybookActions.Incident,
            new FactCondition("user.isAdmin", FactKind.YesNo, FactScope.User, [], ConditionOperator.Is, []),
            StepApproval.Automatic,
            WhenUnknown.Ask,
            "reason",
            new Dictionary<string, IReadOnlyList<string>> { ["b"] = ["2"], ["a"] = ["1"] });
        var text = Explainer.Step(unknownActionStep);
        Assert.Contains("**Automatically**: future-action the incident (a: 1, b: 2)", text, StringComparison.Ordinal);
        Assert.Contains("is false", text, StringComparison.Ordinal);
        Assert.Contains("If that can't be checked, ask.", text, StringComparison.Ordinal);

        Assert.Equal("", Explainer.Or([]));
        Assert.Equal("only", Explainer.Or(["only"]));
        Assert.Equal("a or b", Explainer.Or(["a", "b"]));
        Assert.Equal("a, b or c", Explainer.Or(["a", "b", "c"]));
    }

    [Fact]
    public void Explain_lists_hidden_lookups_licences_enrichment_sources_and_safety_rules()
    {
        var def = new PlaybookDefinition
        {
            Id = "comprehensive",
            Name = "Comprehensive",
            Description = "Checks licences and safety nets.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { AlertNameContains = ["phish"], MustHave = ["account", "device", "email"] },
            Lookups = [new("hiddenAudit", LookupSource.Defender, "DeviceEvents", TimeSpan.FromHours(12), Show: false)],
            Steps =
            [
                new(ActionNames.ConfirmCompromised, PlaybookActions.Accounts,
                    new FactCondition("user.riskLevel", FactKind.Level, FactScope.User, PlaybookFacts.RiskLevels, ConditionOperator.AtLeast, ["medium"]),
                    StepApproval.Automatic, WhenUnknown.Skip, "risk", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.IsolateDevice, PlaybookActions.Devices, null, StepApproval.Required, WhenUnknown.Skip, "device", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.QuarantineFile, PlaybookActions.Files, null, StepApproval.Required, WhenUnknown.Skip, "file", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.BlockIndicator, PlaybookActions.Indicators, null, StepApproval.Automatic, WhenUnknown.Skip, "ioc", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.SoftDeleteEmail, PlaybookActions.Emails, null, StepApproval.Automatic, WhenUnknown.Skip, "mail", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.RevokeSessions, PlaybookActions.UsersWhoClicked, null, StepApproval.Automatic, WhenUnknown.Skip, "click", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.DeleteInboxRule, PlaybookActions.InboxRules, null, StepApproval.Required, WhenUnknown.Skip, "rule", new Dictionary<string, IReadOnlyList<string>>()),
                new(ActionNames.CloseIncident, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "close",
                    new Dictionary<string, IReadOnlyList<string>> { [CloseIncidentAction.ClassificationParameter] = ["BenignPositive"] }),
            ],
        };

        var md = Explainer.Explain(def);

        Assert.Contains("sample rows aren't shown in comments", md, StringComparison.Ordinal);
        Assert.Contains("**Needs**", md, StringComparison.Ordinal);
        Assert.Contains("Entra ID P2", md, StringComparison.Ordinal);
        Assert.Contains("Microsoft Defender for Endpoint (Plan 2)", md, StringComparison.Ordinal);
        Assert.DoesNotContain("Plan 1+", md, StringComparison.Ordinal);
        Assert.Contains("Microsoft Defender for Office 365 (Plan 2)", md, StringComparison.Ordinal);
        Assert.Contains("Enrichment data:", md, StringComparison.Ordinal);
        Assert.Contains("inbox rules", md, StringComparison.Ordinal);
        Assert.Contains("threat intel", md, StringComparison.Ordinal);

        Assert.Contains("**Built-in safety rules**", md, StringComparison.Ordinal);
        Assert.Contains("Protected accounts and devices are never acted on", md, StringComparison.Ordinal);
        Assert.Contains("Never closes an incident involving a protected identity.", md, StringComparison.Ordinal);
        Assert.Contains("Indicator blocking runs automatically only for URLs or file hashes", md, StringComparison.Ordinal);
        Assert.Contains("Email soft-delete runs automatically only when Defender marks the email malicious", md, StringComparison.Ordinal);
        Assert.Contains("Can undo via `respond-undo`: confirm-compromised, isolate-device, block-indicator, soft-delete-email.", md, StringComparison.Ordinal);
        Assert.Contains("Not automatically reversible: quarantine-file, delete-inbox-rule.", md, StringComparison.Ordinal);
    }

    [Fact]
    public void Needs_distinguishes_defender_plan_2_actions_and_advanced_hunting_tables()
    {
        var collectPkg = new PlaybookDefinition
        {
            Id = "collect",
            Name = "Collect",
            Description = "Collects investigation package.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { Severity = [IncidentSeverity.High] },
            Steps = [new(ActionNames.CollectPackage, PlaybookActions.Devices, null, StepApproval.Required, WhenUnknown.Skip, "forensics", new Dictionary<string, IReadOnlyList<string>>())],
        };
        Assert.Contains("Microsoft Defender for Endpoint (Plan 2)", string.Join('\n', Explainer.Needs(collectPkg)), StringComparison.Ordinal);

        var restrictApp = new PlaybookDefinition
        {
            Id = "restrict",
            Name = "Restrict",
            Description = "Restricts app execution.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { Severity = [IncidentSeverity.High] },
            Steps = [new(ActionNames.RestrictAppExecution, PlaybookActions.Devices, null, StepApproval.Required, WhenUnknown.Skip, "contain", new Dictionary<string, IReadOnlyList<string>>())],
        };
        Assert.Contains("Microsoft Defender for Endpoint (Plan 2)", string.Join('\n', Explainer.Needs(restrictApp)), StringComparison.Ordinal);

        var urlClicks = new PlaybookDefinition
        {
            Id = "clicks",
            Name = "Clicks",
            Description = "Queries URL click events.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { Severity = [IncidentSeverity.Medium] },
            Lookups = [new("clicks", LookupSource.Defender, "UrlClickEvents | take 10", TimeSpan.FromHours(6), true)],
            Steps = [new(ActionNames.NotifyTeams, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "notify", new Dictionary<string, IReadOnlyList<string>> { [NotifyTeamsAction.MessageParameter] = ["Checked"] })],
        };
        var clickNeeds = string.Join('\n', Explainer.Needs(urlClicks));
        Assert.Contains("Microsoft Defender for Office 365 (Plan 2)", clickNeeds, StringComparison.Ordinal);
        Assert.DoesNotContain("Defender for Endpoint", clickNeeds, StringComparison.Ordinal);

        var identityHunting = new PlaybookDefinition
        {
            Id = "identity-hunt",
            Name = "Identity hunt",
            Description = "Queries identity hunting table.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { Severity = [IncidentSeverity.Medium] },
            Lookups = [new("logons", LookupSource.Defender, "IdentityLogonEvents | take 10", TimeSpan.FromHours(6), true)],
            Steps = [new(ActionNames.NotifyTeams, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "notify", new Dictionary<string, IReadOnlyList<string>> { [NotifyTeamsAction.MessageParameter] = ["Checked"] })],
        };
        var identityNeeds = string.Join('\n', Explainer.Needs(identityHunting));
        Assert.Contains("Microsoft Defender XDR Advanced Hunting (licence depends on queried tables)", identityNeeds, StringComparison.Ordinal);
        Assert.DoesNotContain("Defender for Endpoint", identityNeeds, StringComparison.Ordinal);
    }

    [Fact]
    public void Explain_omits_needs_and_safety_sections_for_simple_notify_playbook()
    {
        var def = new PlaybookDefinition
        {
            Id = "simple-notify",
            Name = "Simple notify",
            Description = "Posts a card.",
            Owner = "SecOps",
            Trigger = new PlaybookTrigger { Severity = [IncidentSeverity.High] },
            Steps =
            [
                new(ActionNames.NotifyTeams, PlaybookActions.Incident, null, StepApproval.Automatic, WhenUnknown.Skip, "notify",
                    new Dictionary<string, IReadOnlyList<string>> { [NotifyTeamsAction.MessageParameter] = ["High alert"] }),
            ],
        };

        var md = Explainer.Explain(def);
        Assert.DoesNotContain("**Needs**", md, StringComparison.Ordinal);
        Assert.DoesNotContain("**Built-in safety rules**", md, StringComparison.Ordinal);
    }
}
