using Soar.Core.Actions.Devices;
using Soar.Core.Actions.Incidents;
using Soar.Core.Model;

namespace Soar.Core.Playbooks;

public enum ParameterKind
{
    Text,
    YesNo,
    Choice,
    List,
}

/// <summary>A setting under a step's <c>with</c>.</summary>
/// <param name="Template">The text can contain <c>{{fact}}</c> placeholders.</param>
public sealed record PlaybookParameter(string Name, ParameterKind Kind, bool Required, string Description, bool Template = false, IReadOnlyList<string>? Choices = null);

/// <summary>What a step acts on: the <c>to</c> value, the facts it brings into scope, and how to say it in a sentence.</summary>
public sealed record PlaybookTarget(string Name, FactScope Scope, string Phrase, IReadOnlyList<string> Sources);

/// <summary>An action a JSON playbook can use.</summary>
/// <param name="CanBeAutomatic">False when the action always waits for a person, whatever the JSON says.</param>
/// <param name="Verb">Reads as "{Verb} {target phrase}", for example "Sign out every account on the incident".</param>
public sealed record PlaybookAction(
    string Name,
    string Title,
    string Verb,
    string Description,
    bool CanBeAutomatic,
    bool CanUndo,
    IReadOnlyList<PlaybookTarget> Targets,
    IReadOnlyList<string> Sources,
    IReadOnlyList<PlaybookParameter> Parameters)
{
    public bool NotifyOnly => Name == ActionNames.NotifyTeams;
}

/// <summary>
/// Every action a JSON playbook can use. An action the kit has but this list doesn't can't be reached from JSON.
/// <c>PlaybookVocabularyTests</c> checks this list against the action classes.
/// </summary>
public static class PlaybookActions
{
    public static PlaybookTarget Accounts { get; } = new("accounts", FactScope.User, "every account on the incident", []);
    public static PlaybookTarget UsersWhoClicked { get; } = new("usersWhoClicked", FactScope.User, "everyone who reached a link in the emails", [SourceNames.Email]);
    public static PlaybookTarget UsersWhoOpened { get; } = new("usersWhoOpened", FactScope.User, "everyone who opened a flagged attachment", [SourceNames.Email]);
    public static PlaybookTarget Devices { get; } = new("devices", FactScope.Device, "every device on the incident", []);
    public static PlaybookTarget Files { get; } = new("filesOnDevices", FactScope.Device, "every file (SHA-1) on the incident, on every device on the incident", []);
    public static PlaybookTarget Indicators { get; } = new("indicators", FactScope.Indicator, "every IP, domain, URL and file hash on the incident", [SourceNames.ThreatIntel]);
    public static PlaybookTarget Emails { get; } = new("emails", FactScope.Email, "every reported email and its copies", [SourceNames.Email, SourceNames.ThreatIntel]);
    public static PlaybookTarget InboxRules { get; } = new("suspiciousInboxRules", FactScope.User, "every suspicious inbox rule on the accounts", [SourceNames.InboxRules]);
    public static PlaybookTarget AppConsents { get; } = new("riskyAppConsents", FactScope.User, "every high-risk app consent by the accounts", [SourceNames.OAuthGrants]);
    public static PlaybookTarget Incident { get; } = new("incident", FactScope.Incident, "the incident", []);

    public static IReadOnlyList<PlaybookAction> All { get; } =
    [
        new(ActionNames.RevokeSessions, "Sign the user out everywhere", "Sign out", "Revokes the user's sign-in sessions. They sign in again; nothing is lost.",
            true, false, [Accounts, UsersWhoClicked, UsersWhoOpened], [], []),
        new(ActionNames.DisableUser, "Disable the account", "Disable", "Blocks sign-in until someone enables the account again.",
            false, true, [Accounts, UsersWhoClicked, UsersWhoOpened], [], []),
        new(ActionNames.ConfirmCompromised, "Mark the user as compromised", "Mark as compromised", "Sets the user to high risk in Entra ID Protection, so risk-based Conditional Access applies. Needs Entra ID P2.",
            true, true, [Accounts, UsersWhoClicked, UsersWhoOpened], [], []),
        new(ActionNames.ForcePasswordChange, "Force a password change", "Force a password change for", "The user must set a new password at next sign-in.",
            false, true, [Accounts, UsersWhoClicked, UsersWhoOpened], [], []),
        new(ActionNames.DeleteInboxRule, "Delete suspicious inbox rules", "Delete", "Deletes inbox rules that forward mail outside or hide replies. The rule's definition is kept in the incident comment.",
            false, false, [InboxRules], [], []),
        new(ActionNames.RevokeOAuthGrant, "Revoke risky app consents", "Revoke", "Removes a user's consent to an app that can read mail or files.",
            false, true, [AppConsents], [], []),

        new(ActionNames.IsolateDevice, "Isolate the device", "Isolate", "Cuts the device off the network, except from Defender.",
            false, true, [Devices], [],
            [new(IsolateDeviceAction.IsolationTypeParameter, ParameterKind.Choice, false, "Full (default), or Selective to keep Outlook and Teams working.", Choices: ["Full", "Selective"])]),
        new(ActionNames.RestrictAppExecution, "Restrict app execution", "Allow only Microsoft-signed apps on", "Only Microsoft-signed files can run. Softer than isolation: the device keeps its network.",
            false, true, [Devices], [], []),
        new(ActionNames.RunAvScan, "Run an antivirus scan", "Run a quick antivirus scan on", "Microsoft Defender Antivirus quick scan.",
            true, false, [Devices], [], []),
        new(ActionNames.CollectPackage, "Collect evidence", "Collect an investigation package from", "Defender gathers an investigation package to download from the device page. Changes nothing on the device.",
            true, false, [Devices], [], []),
        new(ActionNames.QuarantineFile, "Stop and quarantine the file", "Stop and quarantine", "Stops the file running on the device and quarantines it. Needs the file's SHA-1 on the incident.",
            false, false, [Files], [], []),

        new(ActionNames.BlockIndicator, "Block the indicator", "Block", "Adds a Block indicator in Defender with an expiry. Runs on its own only for a URL or file hash that matches threat intelligence; anything else asks first.",
            true, true, [Indicators], [], []),
        new(ActionNames.SoftDeleteEmail, "Remove the email from mailboxes", "Soft delete", "Moves the email out of every mailbox it reached. Recoverable. Runs on its own only when Defender says it's malicious; anything else asks first.",
            true, true, [Emails], [], []),

        new(ActionNames.NotifyTeams, "Post to Teams", "Post a Teams card about", "Posts a card to the SOC channel, and optionally emails people. Changes nothing, so it runs in DryRun too.",
            true, false, [Incident], [],
            [
                new(NotifyTeamsAction.MessageParameter, ParameterKind.Text, true, "What to say.", Template: true),
                new(NotifyTeamsAction.PriorityParameter, ParameterKind.YesNo, false, "Post to the priority channel."),
                new(NotifyTeamsAction.EmailToParameter, ParameterKind.List, false, "Also email these addresses."),
            ]),
        new(ActionNames.AddIncidentTask, "Add a task for the analyst", "Add a task to", "Puts a step on the incident's task list, so whoever picks it up knows what to do.",
            true, false, [Incident], [],
            [
                new(AddIncidentTaskAction.TitleParameter, ParameterKind.Text, true, "Short name for the task.", Template: true),
                new(AddIncidentTaskAction.DescriptionParameter, ParameterKind.Text, false, "What to do, in full sentences.", Template: true),
            ]),
        new(ActionNames.TagIncident, "Tag the incident", "Tag", "Adds tags to the incident.",
            true, false, [Incident], [], [new(TagIncidentAction.TagsParameter, ParameterKind.List, true, "Tags to add. They can't start with soar-.")]),
        new(ActionNames.AssignIncident, "Assign the incident", "Assign", "Gives the incident an owner, only if it doesn't have one.",
            true, false, [Incident], [], [new(AssignIncidentAction.OwnerParameter, ParameterKind.Text, true, "Sign-in name or object ID of the owner.")]),
        new(ActionNames.SetIncidentSeverity, "Change the severity", "Change the severity of", "Raises or lowers the incident's severity.",
            true, false, [Incident], [], [new(SetIncidentSeverityAction.SeverityParameter, ParameterKind.Choice, true, "The new severity.", Choices: PlaybookFacts.Severities)]),
        new(ActionNames.CloseIncident, "Close the incident", "Close", "Closes the incident with a classification. Never runs when a protected identity is involved.",
            true, false, [Incident], [SourceNames.ProtectedIdentities],
            [
                new(CloseIncidentAction.ClassificationParameter, ParameterKind.Choice, true, "Why it's being closed.", Choices: [.. Enum.GetNames<IncidentClassification>()]),
                new(CloseIncidentAction.CommentParameter, ParameterKind.Text, true, "The closing comment.", Template: true),
            ]),
    ];

    private static readonly Dictionary<string, PlaybookAction> ByName = All.ToDictionary(a => a.Name, StringComparer.Ordinal);

    public static bool TryGet(string name, out PlaybookAction action) => ByName.TryGetValue(name, out action!);
}

/// <summary>Product names on incidents changed over the years. A playbook can use either name and matches both.</summary>
public static class ProductNames
{
    private static readonly string[][] Groups =
    [
        ["Microsoft Defender for Endpoint", "Microsoft Defender Advanced Threat Protection"],
        ["Microsoft Defender for Office 365", "Office 365 Advanced Threat Protection"],
        ["Microsoft Defender for Cloud Apps", "Microsoft Cloud App Security"],
        ["Microsoft Defender for Identity", "Azure Advanced Threat Protection"],
        ["Microsoft Entra ID Protection", "Azure Active Directory Identity Protection"],
        ["App Governance", "Microsoft Application Protection"],
        ["Microsoft Defender for Cloud", "Azure Security Center"],
        ["Microsoft Sentinel", "Azure Sentinel"],
        ["Microsoft Defender XDR", "Microsoft 365 Defender"],
        ["Microsoft Purview Data Loss Prevention", "Microsoft Data Loss Prevention"],
    ];

    /// <summary>Current names, for the schema and the builder page.</summary>
    public static IReadOnlyList<string> Current { get; } = [.. Groups.Select(g => g[0])];

    public static bool Same(string a, string b) =>
        string.Equals(a, b, StringComparison.OrdinalIgnoreCase)
        || Groups.Any(g => g.Contains(a, StringComparer.OrdinalIgnoreCase) && g.Contains(b, StringComparer.OrdinalIgnoreCase));
}
