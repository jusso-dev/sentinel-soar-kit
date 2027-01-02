# Playbooks in JSON

A playbook says what should happen when a certain kind of alert arrives in Sentinel. Each one is a short JSON file in [`playbooks/`](../playbooks). You don't need to write code, and you don't deploy anything: merge the change on GitHub and it's live in about a minute.

```json
{
  "$schema": "../schemas/playbook.schema.json",
  "id": "leaked-credentials",
  "name": "Leaked credentials",
  "description": "Microsoft found the user's password in a leak. Signs them out and asks to force a new password.",
  "owner": "SOC team",
  "trigger": {
    "alertNameContains": ["leaked credential"],
    "mustHave": ["account"]
  },
  "steps": [
    { "do": "revoke-sessions", "because": "{{user.name}}'s password is in a known leak" },
    { "do": "force-password-change", "because": "The leaked password still works until it's changed" }
  ]
}
```

In words: when an incident has an alert with "leaked credential" in its name, and an account on it, sign the user out straight away, and ask in Teams before forcing a new password.

## Turn on a playbook that already exists

Open an issue on GitHub and choose **SOAR change**. Pick "Change how a playbook runs", type the playbook's id from the table below, and start with **DryRun**. A pull request opens by itself, with an explanation of what will change. When someone approves and merges it, the playbook is on.

By hand, it's one line in `clients/<client>/soar.config.json`:

```json
"playbooks": { "leaked-credentials": "DryRun" }
```

| Mode | What happens |
|---|---|
| `Off`, or not listed | It doesn't run |
| `DryRun` | It comments on the incident with what it would have done. Teams cards are real; nothing else is |
| `ApprovalOnly` | It asks in Teams before every action |
| `Enforce` | It does the automatic steps, and asks for the rest |

A playbook can only be stricter than the client. If the client is in `DryRun`, so is every playbook, whatever its own mode says.

**Go up one mode at a time.** Leave it in `DryRun` until you've seen it on at least five real incidents and agree with what it would have done. The SOAR operations workbook has a "Ready to leave DryRun?" table for this.

## Make a new playbook

**With the builder (no JSON).** Download this repository, or just the [`studio/`](../studio) folder, and open `studio/index.html` in a browser. Fill in the form. It explains your playbook in plain English as you go, points out mistakes, writes a test for you, and opens GitHub with the file filled in. Nothing you type leaves the page until you press **Create on GitHub**.

**By copying one.** Pick the closest playbook in [`playbooks/`](../playbooks), copy it under a new name, and change it. Editors such as VS Code suggest what can go where, because of the `$schema` line.

Either way, open a pull request. GitHub then checks the playbook and comments with what it does, which clients it affects, and anything to look at before approving.

To give one client its own version, put a file with the same name in `clients/<client>/playbooks/`. It replaces the shared one for that client only. Later changes to the shared one don't reach that client; the comment on a pull request says so when one is made.

## The library

19 playbooks ready to use. None is on until a client lists it.

| Playbook | What it's for | Does by itself | Asks first |
|---|---|---|---|
| `admin-at-risk` | An admin account is on a medium or high identity incident. Pages someone and lists the steps to do by hand, because the kit never acts on admins | `set-incident-severity`, `notify-teams`, `add-incident-task` | Nothing |
| `anonymous-ip-signin` | Sign-in from Tor or an anonymous proxy. Signs out risky or multi-country accounts straight away, and asks a person for the rest | `revoke-sessions` (if risky or 3+ countries), `tag-incident`, `add-incident-task` | `revoke-sessions` (otherwise), `force-password-change` (high risk) |
| `close-informational` | Closes quiet informational incidents: no threat intelligence match, nothing related, no protected account | `close-incident` | Nothing |
| `compromised-sender` | Exchange Online stopped a user sending, or saw them send far too much. Usually somebody else is using the mailbox | `revoke-sessions`, `add-incident-task`, `notify-teams` | `force-password-change`, `delete-inbox-rule` |
| `credential-dumping` | Something is reading passwords from memory on a device | `collect-package`, `add-incident-task`, `notify-teams` | `isolate-device`, `revoke-sessions` |
| `data-exfiltration` | A large or unusual download or share. Could be an attacker, or someone leaving | `tag-incident`, `add-incident-task`, `notify-teams` | `revoke-sessions` |
| `defender-tampering` | Something tried to disable Microsoft Defender Antivirus or tamper with the endpoint sensor | `collect-package`, `run-av-scan`, `add-incident-task`, `notify-teams` | `isolate-device`, `restrict-app-execution` |
| `executive-watch` | Medium and high incidents that involve senior people. Edit the job titles to suit | `notify-teams`, `tag-incident` | Nothing |
| `impossible-travel` | Impossible or atypical travel alerts. Signs out risky or multi-country accounts straight away, and asks a person for the rest | `revoke-sessions` (if risky or 3+ countries), `add-incident-task`, `notify-teams` (high risk) | `revoke-sessions` (otherwise), `force-password-change` (high risk) |
| `leaked-credentials` | The user's password was found in a leak | `revoke-sessions`, `add-incident-task` | `force-password-change` |
| `malicious-file` | A bad file on a device. Removes it, stops it running anywhere else, and pages someone when it's on five devices or more | `block-indicator`, `run-av-scan`, `notify-teams` | `quarantine-file` |
| `mfa-fatigue` | Repeated MFA prompts. The attacker already has the password | `revoke-sessions`, `add-incident-task` | `force-password-change`, `confirm-compromised` |
| `mfa-method-tampering` | Suspicious MFA registration or security-info change. Pulls Entra audit rows, signs out risky users, and asks before anything disruptive | `revoke-sessions` (if risky), `add-incident-task`, `notify-teams` (if risky) | `revoke-sessions` (otherwise), `force-password-change` |
| `out-of-hours-high` | High incidents outside business hours go to the priority channel | `notify-teams` | Nothing |
| `password-spray` | One password tried on many accounts. Acts only on the accounts Entra ID sees as risky | `revoke-sessions`, `add-incident-task`, `notify-teams` | `force-password-change` |
| `ransomware` | Possible ransomware on a device. Approvers have 15 minutes | `set-incident-severity`, `collect-package`, `block-indicator`, `add-incident-task`, `notify-teams` | `isolate-device`, `restrict-app-execution` |
| `recurring-incident` | The same low or medium alert, 5 or more times in a week. Asks someone to fix the cause | `tag-incident`, `add-incident-task` | Nothing |
| `suspicious-script` | Suspicious PowerShell or scripts. Goes further only when Defender sees the device as risky | `run-av-scan`, `collect-package` | `restrict-app-execution` |
| `token-theft` | A stolen session, often from a fake sign-in page | `revoke-sessions`, `confirm-compromised`, `add-incident-task`, `notify-teams` | `disable-user`, `delete-inbox-rule` |

Phishing, malware, risky sign-in, inbox rule and app consent alerts are already handled by the playbooks built into the kit ([architecture.md section 13](architecture.md#13-playbook-catalogue)). Yours run as well as those. If both do the same thing to the same user or device, it happens once, and approvers are asked once.

## What goes in the file

### trigger: which incidents

Fill in one or more. Every line you fill in must match. Within a line, any one value is enough.

| Setting | Matches when |
|---|---|
| `alertNameContains` | An alert's name, or the name of the analytics rule that raised it, has one of these phrases. Capitals don't matter |
| `severity` | `Informational`, `Low`, `Medium` or `High` |
| `products` | One of these Microsoft products raised it. Old and new product names both work |
| `tactics` | It has one of these MITRE ATT&CK tactics, for example `CredentialAccess` |
| `mustHave` | It has **all** of these on it: `account`, `device`, `ip`, `domain`, `url`, `file`, `email`, `app` |
| `tagged`, `notTagged` | It has one of these tags, or none of them |
| `everyIncident` | `true` runs on everything. Use it instead of the others |

**Use the alert's name, not the incident's title.** The Defender portal makes up titles, such as "Multi-stage incident involving Initial access", and changes them as an incident grows. To find an alert's name, open the incident and look at its **Alerts** tab.

`alertNameContains`, `products` and `tactics` must all match on the same alert. An incident can hold alerts that have nothing to do with each other.

**When an incident has other alerts too**, the playbook acts only on the accounts, devices, files and emails that are on the alerts it matched. If the kit can't tell which those are, it asks before every action. It never closes an incident it only looked at part of.

**When an alert is added later**, the playbook runs again for that alert if it matches. It doesn't ask again while an earlier card is open, or repeat what it has just done. "Just" is 4 hours for signing someone out, a scan or an evidence package, and a day for isolating a device, restricting its apps, disabling an account, confirming it as compromised or forcing a password change. After that a new alert is treated as new. Everything else is done once.

### steps: what to do

| Setting | Meaning |
|---|---|
| `do` | The action. See [Actions](#actions) |
| `to` | What to act on, when the action has a choice. Otherwise leave it out |
| `when` | Only do it if this is true. Leave it out to always do it |
| `ifUnknown` | What to do when the `when` can't be checked, for example because a lookup failed. `skip` (the default) or `ask` |
| `approval` | `automatic` or `required`. Leave it out for the action's usual setting |
| `because` | The reason approvers read, and the audit log keeps |
| `with` | The action's own settings |

Automatic steps run first, in order. The rest go on one approval card. If two steps do the same thing to the same user or device, the first one that applies wins, so you can write "high risk: just do it" and then "otherwise: ask".

### when: conditions

A condition names a [fact](#facts) and compares it:

```json
{ "fact": "user.riskLevel", "atLeast": "medium" }
```

| Comparison | Works on |
|---|---|
| `is`, `isNot` | Anything except lists. Give a list of values to mean "one of these" |
| `contains`, `doesNotContain` | Text and lists |
| `atLeast`, `atMost` | Numbers and levels |

A list of conditions means all of them. For anything else, use `anyOf`, `allOf` or `not`:

```json
"when": { "anyOf": [
  { "fact": "user.riskLevel", "is": "high" },
  { "fact": "signIns.countryCount", "atLeast": 3 }
] }
```

**When something can't be checked, a condition is never true.** If Entra ID can't say how risky a user is, "risk is high" and "risk isn't high" are both unanswered, so the step is skipped (or asked about) and the incident comment says why.

A step checks facts about the thing it acts on. A step on accounts checks each account by itself. If you use a fact about something else, such as a user fact on a step about the incident, it's true when **any** user matches. The one exception is `close-incident`, where **every** user must match.

### Filling in names and numbers

Text in `because`, `message`, `title`, `description` and `comment` can use any fact in double curly brackets: `"{{user.name}} signed in from {{signIns.countries}}"`.

### lookups: your own KQL

If you know KQL, a playbook can run its own read-only queries first and use the results.

```json
"lookups": [
  {
    "name": "refused",
    "source": "sentinel",
    "query": [
      "SigninLogs",
      "| where tolower(UserPrincipalName) in (accounts)",
      "| where ResultType == \"500121\"",
      "| summarize Prompts = count()"
    ],
    "lookbackHours": 24
  }
]
```

Then check `lookup.refused.rows` (how many rows came back, counted up to 1000; for more, count in the query with `summarize`) or `lookup.refused.Prompts` (a column from the first row). `source` is `sentinel` or `defender` (Advanced Hunting). The first rows are shown in the incident comment unless you set `"show": false`.

These names are filled in from the incident. Each is a list, so use `in (accounts)` or `has_any (domains)`:

| Name | What's in it |
|---|---|
| `accounts` | Sign-in names of the accounts, lower case. |
| `accountIds` | Entra object IDs of the accounts. |
| `devices` | Defender machine IDs. |
| `deviceNames` | Device names, lower case. |
| `ips` | IP addresses. |
| `domains` | Domains, lower case. |
| `urls` | URLs. |
| `files` | File hashes, lower case. |
| `senders` | Email sender addresses, lower case. |
| `messageIds` | Network message IDs of the emails, lower case. |

GitHub checks the KQL for mistakes. A lookup must be a single read-only query (only `let` statements may precede a semicolon; dot management commands, control statements such as `set`/`alias`/`declare`/`restrict`, operators reaching outside this tenant, and `evaluate` plugins outside `bag_unpack`, `pivot`, `narrow`, `autocluster`, `basket` and `diffpatterns` are refused). Each query can look back at most 30 days (720 hours), and a playbook can have at most 5 lookups and 20 steps.

### limits

| Setting | Default | Meaning |
|---|---|---|
| `maxRunsPerHour` | 25 (range 1–500) | After this many runs in an hour, everything needs approval. Catches a playbook that matches far more than you meant |
| `approvalMinutes` | The client's setting (range 5–1440) | How long approvers have. After that, nothing happens and the incident is tagged `soar-skipped:timed-out` |

### tests

A test is an example incident and what should happen. They run on every change, so an edit can't quietly change what a playbook does. A playbook needs at least one before a client can run it in `Enforce`.

```json
"tests": [
  {
    "name": "Acts on a risky user",
    "incident": { "alertName": "Password Spray", "severity": "High", "accounts": ["alice@contoso.com"] },
    "given": { "user.riskLevel": "high" },
    "expect": { "automatic": ["revoke-sessions"], "approval": ["force-password-change"] }
  }
]
```

`given` pretends facts have a value. A fact you don't list is unknown, and `null` says so on purpose. `"expect": { "runs": false }` checks that a playbook leaves an incident alone.

## What a playbook can't do

The JSON chooses actions. It can't switch off the kit's own rules, which are in code and checked again just before every action:

- Disruptive actions always need someone in `SOAR-Approvers`, who can't approve an action on their own account.
- Protected accounts and devices are never touched. Allowlisted domains, addresses and files are never blocked.
- An IP address or domain, or anything without a threat intelligence match, is never blocked without asking. The same goes for removing an email Defender hasn't judged malicious, unless it's a copy (same sender and subject) of one it has. Sharing only a link's domain or an attachment with a malicious email isn't enough.
- More than 5 users, 10 devices or 20 indicators on one incident means everything needs approval.
- An incident with a protected account on it is never closed. Nor is one that has gained an alert, or a higher severity, since the playbook looked at it.
- If Sentinel doesn't say which alerts an incident has, or which product they're from, every action on a user, device or email needs approval.
- The kill switch stops JSON playbooks too.
- Playbooks skip incidents the kit raises about itself, such as "automation attempted an action on a protected target", so they can't set themselves off.

## Actions

"By itself" says whether the action can run without a person. "Undo" says whether **Undo SOAR actions** can reverse it ([runbook](runbook.md#undo-what-the-kit-did)).

| `do` | What it does | `to` | By itself | Undo | `with` |
|---|---|---|---|---|---|
| `revoke-sessions` | Sign the user out everywhere | `accounts`, `usersWhoClicked`, `usersWhoOpened` | Yes | No | None |
| `disable-user` | Disable the account | `accounts`, `usersWhoClicked`, `usersWhoOpened` | Never | Yes | None |
| `confirm-compromised` | Mark the user as compromised | `accounts`, `usersWhoClicked`, `usersWhoOpened` | Yes | Yes | None |
| `force-password-change` | Force a password change | `accounts`, `usersWhoClicked`, `usersWhoOpened` | Never | Yes | None |
| `delete-inbox-rule` | Delete suspicious inbox rules | `suspiciousInboxRules` | Never | No | None |
| `revoke-oauth-grant` | Revoke risky app consents | `riskyAppConsents` | Never | Yes | None |
| `isolate-device` | Isolate the device | `devices` | Never | Yes | `isolationType` (optional) |
| `restrict-app-execution` | Restrict app execution | `devices` | Never | Yes | None |
| `run-av-scan` | Run an antivirus scan | `devices` | Yes | No | None |
| `collect-package` | Collect evidence | `devices` | Yes | No | None |
| `quarantine-file` | Stop and quarantine the file | `filesOnDevices` | Never | No | None |
| `block-indicator` | Block the indicator | `indicators` | Yes | Yes | None |
| `soft-delete-email` | Remove the email from mailboxes | `emails` | Yes | Yes | None |
| `notify-teams` | Post to Teams | `incident` | Always (it changes nothing) | No | `message`, `priority` (optional), `emailTo` (optional) |
| `add-incident-task` | Add a task for the analyst | `incident` | Yes | No | `title`, `description` (optional) |
| `tag-incident` | Tag the incident | `incident` | Yes | No | `tags` |
| `assign-incident` | Assign the incident | `incident` | Yes | No | `owner` |
| `set-incident-severity` | Change the severity | `incident` | Yes | No | `severity` |
| `close-incident` | Close the incident | `incident` | Yes | No | `classification`, `comment` |

## Facts

| Fact | Kind | What it says |
|---|---|---|
| `incident.title` | text | The incident's title, for messages. Defender renames incidents, so use incident.alertNames in conditions. |
| `incident.alertNames` | list | Names of the alerts on the incident. |
| `incident.severity` | level: Informational, Low, Medium, High | The incident's severity. |
| `incident.products` | list | Microsoft products that raised the alerts. |
| `incident.tags` | list | Tags on the incident when it arrived. |
| `incident.tactics` | list | MITRE ATT&CK tactics on the incident. |
| `incident.number` | number | The incident number shown in Sentinel. |
| `incident.accountCount` | number | How many accounts are on the incident. |
| `incident.deviceCount` | number | How many devices are on the incident. |
| `incident.relatedCount` | number | Other recent incidents that share a user, device, indicator or the same alerts. |
| `incident.repeatCount` | number | Other recent incidents with the same alerts. |
| `incident.threatIntelMatch` | yes or no | Any indicator or email sender on the incident is in the client's threat intelligence. |
| `incident.involvesProtectedIdentity` | yes or no | Any account on the incident is protected (break-glass, admin or in the protected group). |
| `incident.usersWhoClickedCount` | number | How many people reached a link in the emails on this incident. |
| `incident.usersWhoOpenedCount` | number | How many people opened, saved or ran an attachment that Defender or threat intelligence flagged. Needs Defender for Endpoint Plan 2. |
| `incident.fileDeviceCount` | number | On how many devices the most widespread file on this incident has been in the last 30 days. Needs Defender for Endpoint Plan 2. |
| `time.businessHours` | yes or no | It's inside the client's business hours (soar.config.json, businessHours). |
| `user.name` | text | The user's sign-in name. |
| `user.riskLevel` | level: none, low, medium, high | Entra ID Protection's risk level for the user. Needs Entra ID P2. |
| `user.department` | text | The user's department in Entra ID. |
| `user.jobTitle` | text | The user's job title in Entra ID. |
| `user.enabled` | yes or no | The account is enabled. |
| `user.isAdmin` | yes or no | The user holds any Entra directory role. |
| `user.roles` | list | Entra directory roles the user holds, active or eligible. |
| `signIns.count` | number | Sign-ins in the last 7 days. |
| `signIns.failures` | number | Failed sign-ins in the last 7 days. |
| `signIns.countryCount` | number | How many countries the user signed in from in the last 7 days. |
| `signIns.countries` | list | Countries the user signed in from in the last 7 days (two-letter codes). |
| `device.name` | text | The device's name. |
| `device.riskScore` | level: None, Informational, Low, Medium, High | Defender for Endpoint's risk score for the device. |
| `device.exposure` | level: None, Low, Medium, High | Defender's exposure level for the device. |
| `device.os` | text | Operating system, as Defender names it. |
| `device.health` | text | Sensor health, for example Active or Inactive. |
| `device.group` | text | Defender device group. |
| `device.tags` | list | Defender device tags. |
| `indicator.type` | text | What the indicator is: ip, domain, url or file. |
| `indicator.value` | text | The IP address, domain, URL or file hash. |
| `indicator.threatIntelMatch` | yes or no | The indicator is in the client's threat intelligence. |
| `email.sender` | text | The sender's address. |
| `email.senderDomain` | text | The part of the sender's address after the @. |
| `email.subject` | text | The email's subject. |
| `email.threats` | list | Defender's verdicts on the email, for example Phish or Malware. |
| `email.isMalicious` | yes or no | Defender says the email is phishing or malware. |

## Check it on your own computer

GitHub does all of this for you. With the .NET SDK installed you can do it before you push:

```sh
dotnet run --project tools/soar -- check                  # every playbook, client and test
dotnet run --project tools/soar -- check my-playbook.json # one file, before it's in the repository
dotnet run --project tools/soar -- explain ransomware     # plain English
dotnet run --project tools/soar -- try ransomware         # what it does with the sample incidents
dotnet run --project tools/soar -- new my-playbook --from ransomware
```

## If something isn't right

| What you see | What to do |
|---|---|
| The pull request check fails | Open the check. Each line says which step is wrong and what to change |
| The playbook didn't run | Is it in the client's `playbooks` list, and does an alert's name really contain those words? Look at the incident's **Alerts** tab, not its title. Try the name in a test |
| The incident comment says a step was skipped because something "isn't known" | A lookup failed, or the client doesn't have the licence. Set `"ifUnknown": "ask"` if a person should decide |
| The comment says it "has run more than 25 times this hour" | The trigger matches more than you meant. Narrow it, or raise `maxRunsPerHour` |
| Publishing stops with "need a Graph or Defender role" | A client admin has to grant it: [gitops.md](gitops.md#permissions) |
| Publishing stops with "no action called" | The playbook uses something newer than this client's release. Update the client first |
| Everything needs approval, because entities "couldn't be checked" | The incident has other alerts, and the kit couldn't look up whose this one is. [More](runbook.md#incidents-that-grow-or-merge) |
| No comment from a playbook at all | If its conditions were checked and none applied, it says nothing on purpose |
