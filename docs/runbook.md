# Runbook

Shared runbook for every client deployment (DESIGN.md section 15). Client-specific values (resource names, groups, approvers) are in `clients/<name>/soar.config.json` and `ONBOARDING.md`.

Status: matches the code and Bicep as built. Exercised locally with stand-ins (see [verification.md](verification.md)) and in the dev tenant (tier `none`, no Defender licences; see [dev-testing.md](dev-testing.md)); confirm private-network and Defender-licensed steps during the first client onboarding. Deployment and onboarding are in [deployment.md](deployment.md).

## Daily use

What an analyst does during a normal shift:

1. **Triage incidents with SOAR comments and tags.** Check the enrichment comment and `soar-*` tags first. In `DryRun`, verify the planned actions match what you would have done before promoting the client or playbook.
2. **Handle Teams approval cards.** Confirm the named user, device, email subject, or OAuth app on the card. Before approving device isolation, check for the VPN warning and confirm the host is not a critical server. Only members of `SOAR-Approvers` can approve or deny, and you cannot approve actions on your own account.
3. **Review `soar-clean` phishing reports.** By default (`phishing.closeClean: false`), user-reported emails with no malicious verdict or TI hit stay open tagged `soar-clean` because a phish from a fresh lookalike domain passes all automated checks. Inspect the message before closing.
4. **Act immediately on priority cards.** Break-glass sign-ins, privileged roles assigned outside PIM, protected targets (`soar-skipped:protected`), and High-severity `Not everything was done` / `Nobody decided` cards require manual intervention. Priority cards are also emailed to `onCall.emailTo`.
5. **Make routine configuration changes through Git.** Use **New issue > SOAR change** to toggle a playbook, allowlist a domain, or protect a user/device, or use [`studio/index.html`](../studio/index.html) to author a JSON playbook. Review the plain-English PR comment before merging ([gitops.md](gitops.md)).
6. **Watch operational health.** Check the **SOAR operations** workbook during the week and review the **Weekly report** on Monday morning for failing connectors, expiring blocks, unposted cards, and known-benign rules due for review.

## Kill switch

Fastest first (DESIGN.md 9.3).

Use `scripts/Set-KillSwitch.ps1` for all three levels. It shows the impact, asks for confirmation, and supports `-WhatIf`.

```powershell
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -FunctionAppName func-soar-<client>-<hash> -Mode Off                                 # level 1
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -FunctionAppName func-soar-<client>-<hash> -Action IsolateDevice -Enabled $false      # level 2
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Level AutomationRules -Mode Off -LogicAppName la-soar-<client>-<hash> `
  -WorkspaceResourceGroup <sentinel-rg> -WorkspaceName <workspace>                                                                                              # level 3a
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Level LogicApps -Mode Off -LogicAppName la-soar-<client>-<hash>                      # level 3b
```

**Without a terminal:** Actions > **Kill switch** > Run workflow. Choose the client, the environment and the mode. It takes effect in seconds once the run starts, and can only make things stricter. It has its own runner, so it never waits for a deployment, and pressing it again never waits for the press before: the newer one takes over. It needs the `<client>-<environment>-killswitch` environment ([gitops.md](gitops.md#set-it-up)).

A level 1 kill switch blocks deployments to that environment, because a deployment re-applies `mode` from `soar.config.json` and would switch everything back on. The deployment stops with "The kill switch is on". To go back to normal, either:

- run `Set-KillSwitch.ps1` with the mode that's in `soar.config.json` (or `-Action <Key> -Enabled $true`), or
- run `deploy-client.yml` by hand with `clear_kill_switch` ticked.

**If a deployment is already running**, it replaces every setting, the switch included. So the script stays open until that deployment ends, puts the switch back within seconds if it was replaced, and the deployment stops at its next step. Don't interrupt it. The app may then be part way between two releases: once the switch is back to normal, run `gitops.yml` with `force`, or `deploy-client.yml`, to finish.

To make the change permanent, change `mode` in `soar.config.json` as well. Levels 3a and 3b don't block deployments: a deployment turns the automation rules and the Logic App back on.

1. **App setting.** Set `Soar__Mode` on the Function app:
   - `Off`: nothing runs, no cards, no incident comments.
   - `DryRun`: enrichment, decisions, audit and comments; no response API calls.
   - `ApprovalOnly`: every action needs a Teams approval.
   - `Enforce`: normal running.

   Setting names are case-insensitive. Deployments write them in the config's camelCase (`Soar__mode`); the script reuses whichever casing is already there.

   The mode is read on every action, so an orchestration already waiting for approval also stops: the approved action is recorded as `Disabled`.

2. **One action only.** `Soar__Actions__<Key>__Enabled=false`, where `<Key>` is `RevokeSessions`, `DisableUser`, `ConfirmCompromised`, `ForcePasswordChange`, `IsolateDevice`, `RunAvScan`, `CollectPackage`, `BlockIndicator`, `SoftDeleteEmail`, `DeleteInboxRule`, `RevokeOauthGrant`, `CloseIncident`, `NotifyTeams`, `RestrictAppExecution`, `QuarantineFile`, `AddIncidentTask`, `TagIncident`, `AssignIncident` or `SetIncidentSeverity`. To turn off a whole quick win, set it to `false` under `quickWins` in `soar.config.json` and redeploy. To turn off one JSON playbook, set it to `Off` under `playbooks`: no deployment needed. Either one also stops what's waiting on an approval card: approving it then does nothing, and a card says so.

3. **Disable the automation rules** in Sentinel, then **disable the Logic App workflows**.

## Which environment gets the incidents

A client with both a pilot and a prod environment sends its incidents to the one named in `deployment.incidentsHandledBy` in `soar.config.json` ([deployment.md](deployment.md#pilot-and-prod-side-by-side)). To move them, change it, merge, and deploy the environment that should have them. The other one gets nothing from the moment that deployment finishes. Runs it had already started, and its open approval cards, carry on.

## Undo what the kit did

In the Defender portal, select the incident in the **Incidents** list, choose **Run playbook** and run `respond-undo`. On the newer case pages it's under the three dots > **Actions > Run playbook**. In the Azure portal, until Sentinel leaves it on 31 March 2027, it's **Actions > Run playbook** on the incident.

You need the **Microsoft Sentinel Playbook Operator** role on the SOAR resource group and **Microsoft Sentinel Responder** on the Sentinel one. An incident that's only a few minutes old may say it can't access the data yet: Defender incidents take up to 5 minutes to reach Sentinel.

An approval card lists everything on that incident that can be reversed, newest first. When someone in `SOAR-Approvers` approves it, the kit reverses all of it, comments on the incident and tags it `soar-undone`. Nothing happens without an approval, and you can run it again later if more was done. An account or device can be contained for more than one incident, and undo lifts it for all of them: the card marks such a step with **CAREFUL** and names the other incidents. If only the rest should be undone, deny the card and use [the table below](#rolling-back-one-action-by-hand). The names come from the audit log, which can be a few minutes behind. It covers the built-in playbooks and the JSON ones. Releasing a device is checked like isolating one: a second comment says whether it took effect, and one that failed is offered again. If the device is off and Defender hasn't isolated it yet, undo cancels the waiting isolation. Wait for that comment, up to 15 minutes, before you run undo again on the same incident.

If Defender merged another incident into this one, what the kit did for the alerts that came with it is on the card too. You can't open the old incident in the Defender portal.

**A card can be out of date by the time somebody approves it.** If another incident asks for the same containment after the card was posted, such as disabling the same account again, the kit doesn't lift it. It says so on the incident and in Teams (`soar-skipped:relied-on`). Run undo again: the new card names the other incident, and approving that lifts it everywhere.

Only actions taken since the release that added this are listed. For anything else, or to reverse just one action, use the table below.

## Incidents that grow or merge

Defender adds alerts to incidents that already exist, renames them, and merges ones it thinks are the same attack. What the kit does about it:

| What you see | Why |
|---|---|
| A second comment from the same playbook, "added after this playbook first ran" | An alert joined the incident. The playbook ran again, for that alert only |
| A comment that lists people or devices "left alone" | They're on the incident's other alerts, which this playbook isn't for |
| Everything needs approval, because entities "couldn't be checked" | The alert wasn't in Sentinel's `SecurityAlert` table yet, or the lookup failed. The kit couldn't tell whose alert it is. Check each target on the card |
| "Card 1 of 3" on an approval card | A card lists every action it covers, 20 at most, so a long plan takes several. The next one is posted when this one is answered. They share one time limit |
| "Not closed: it has 5 alerts now" | An alert joined after the playbook decided to close it. Somebody needs to look |
| "The account was already disabled", "already confirmed compromised", or "an indicator ... the kit didn't make" | It was left alone, so that undo can't reverse something the kit didn't do |
| "Not everything was done on a High incident" card | An action failed, or its target couldn't be checked against the protected list, so the kit refused. The card says which. For a failure, check whether it took effect before trying again: a request can time out and still go through. For "Not checked", look at `soar-skipped:guard-error` and `misconfigured` below |
| "The kit couldn't work out what to do about this incident" on that card | Planning failed three times, for example because storage or the playbooks couldn't be read. **Nothing was done.** Handle the incident by hand, and look up the correlation ID in Application Insights |
| "Not confirmed" on that card | Defender accepted an isolation, app restriction or quarantine but hadn't done it 15 minutes later, usually because the device is off. **It isn't contained yet.** Defender does it when the device is back; watch it in the action centre, and find the device if you can. The incident's second comment says what became of each one |
| "Nobody decided on a High incident" card | An approval ran out of time, its card couldn't be posted, or only people outside `SOAR-Approvers` answered. **The actions on the card weren't done, and that playbook won't ask again.** Do them in the Defender or Entra portal if they're still needed. If it says the approval card couldn't be posted, also check the `approval` workflow's run history and the Teams connection |
| "The kit acted on a High incident and couldn't comment on it" card | Sentinel didn't take the comment, after three tries. The card lists what was done, and none of that needs doing again. Add it to the incident by hand; the details are in `SoarAudit_CL`, under the card's correlation ID |
| "Incident closed" on a "Not everything was done" card | Somebody closed the incident as a false positive or benign after the kit asked for approval, so the action wasn't done, although it was approved. If it's still needed, do it in the Defender or Entra portal. An incident closed as a true positive, or without a verdict, doesn't stop an approval |
| "Approvers were already asked, or it was refused" | An earlier card for the same action on the same target is still open, or was answered. It isn't asked again until that card's time is up |
| The kit did nothing on an incident tagged `Redirected` | Defender merged it into another incident and closed it. The kit works on the other one |
| "None of this incident's alerts are ones respond-email handles" in the workflow's run history | The rule fires on the product. The responder then checks the alert's name |

**One gap.** If Defender merges an incident while its approval card is open, the approved action still runs, but its comment goes on the old, closed incident. `SoarAudit_CL` has it, and undo finds it from the new incident.

## Rolling back one action by hand

Each action's audit row in `SoarAudit_CL` has the target, the outcome and the correlation ID. What the action reported, such as an indicator's ID, is in the kit's comment on the incident.

```kusto
SoarAudit_CL
| where CorrelationId == "<correlation id from the incident comment>"
| project TimeGenerated, Action, Target, Decision, Result, ApprovedBy, ErrorCode
```

"Undo" below means `respond-undo` reverses it.

| Action | Rollback |
|---|---|
| `revoke-sessions` | None. The user signs in again. |
| `disable-user` | Undo. Or re-enable the account (`accountEnabled: true`). |
| `confirm-compromised` | Undo. Or dismiss user risk once cleared. |
| `isolate-device` | Undo. Or release from isolation in the Defender portal, or the `unisolate` API. |
| `run-av-scan`, `collect-package` | None needed. |
| `restrict-app-execution` | Undo. Or remove the app restriction on the device page in the Defender portal. |
| `quarantine-file` | Restore it from quarantine: the file's page in the Defender portal, or `MpCmdRun.exe -Restore` on the device. |
| `block-indicator` | Undo. Or delete the indicator in the Defender portal (the kit's comment on the incident has its ID), or let it expire (default 30 days). |
| `soft-delete-email` | Undo: the mail goes back to the folder it was in. If the kit doesn't know which (Defender may have removed it first), undo leaves it and says so: find it in Explorer. Or remediate again with `moveToInbox`. Also recoverable by the user and admin. |
| `force-password-change` | Undo, if the user hasn't changed it yet. |
| `delete-inbox-rule` | Recreate it by hand. The deleted rule's definition is in the kit's comment on the incident. |
| `revoke-oauth-grant` | Undo. Re-creates the grant. |
| `close-incident` | Reopen the incident in the portal. Noise-reduction closes say which known-benign rule matched. |
| `add-incident-task`, `tag-incident`, `assign-incident`, `set-incident-severity` | Change it back on the incident. |

An undone action is audited as `<action>:rollback`, with who approved it.

## Incident tags

| Tag | Meaning |
|---|---|
| `soar-dryrun` | Ran in DryRun |
| `soar-actioned` | At least one action succeeded |
| `soar-approved-by:<upn>` | Who approved |
| `soar-undone` | Something the kit did was reversed |
| `soar-failed` | At least one action failed. Check the comment and `SoarAudit_CL`. |
| `soar-skipped:protected` | A protected identity or device was hit. **Look now.** |
| `soar-skipped:timed-out` | Nobody approved in time. No action taken. |
| `soar-skipped:denied` | An approver said no |
| `soar-skipped:incident-closed` | The incident was closed as a false positive or benign after the kit asked for approval, so the action wasn't done, although it was approved |
| `soar-skipped:playbook-off` | The playbook was switched off or set to DryRun, or its quick win was switched off, after the kit asked for approval, so the action wasn't done, although it was approved |
| `soar-skipped:relied-on` | An undo was approved, but another incident had asked for the same containment since the card was posted, so it was left in place. Run undo again |
| `soar-skipped:not-approver` | The response came from someone outside `SOAR-Approvers` |
| `soar-skipped:self-approval` | Someone tried to approve an action on their own account |
| `soar-skipped:allowlisted` | Indicator on the client allowlist, or the hash of an empty file |
| `soar-skipped:shared-service` | An address everybody needs, such as a Microsoft sign-in page. It isn't blocked, and a card says so. **Don't block it by hand.** Look at what the link does: it can ask people to give a malicious app access |
| `soar-skipped:already-pending` | The same Defender machine action was already pending |
| `soar-clean` | A phishing report with nothing found against it (7.1). **That isn't proof it's harmless**, so look at the message and close it yourself. With `phishing.closeClean` on, the kit closes it as a false positive |
| `soar-duplicate` | Likely duplicate of an earlier incident with the same alerts and a shared entity (7.10). No Teams card if the earlier one would have had one |
| `soar-would-close` | Matches a known-benign rule still in its DryRun period (7.10); comment only |
| `soar-audit` | The kit raised this incident about itself: a protected target, runaway automation or a failed action. JSON playbooks skip these, so they can't set themselves off |
| `soar-breakglass`, `soar-privileged-role`, `soar-oauth-consent` | Set by the 7.7, 7.8 and 7.9 analytics rules. Break-glass and privileged-role incidents get a priority card. |
| `soar-skipped:already-owned` | A playbook would have assigned the incident, but someone owns it |
| `soar-skipped:guard-error` / `misconfigured` | The guard couldn't complete, so the action was refused. Check Graph or Defender health and the config. |

## When a protected target is hit

The responder refuses the action, tags `soar-skipped:protected` and posts "an incident involves a protected account or device" to the priority channel. Treat it as High:

1. Read the incident and the enrichment comment.
2. If it's a break-glass account, follow the client's break-glass procedure. A break-glass sign-in is either an emergency or a serious compromise.
3. Any containment on a protected identity or device is a manual decision by a named person.
4. Check the account or device is still in the protected group or tag it should be in.

## Approvals

- Only members of `SOAR-Approvers` can approve. The responder checks this itself; the Teams card alone isn't trusted.
- You can't approve an action on your own account (including revoking an OAuth grant on your own account). A response from a non-approver, self-approver, or failed Graph lookup re-posts the card for the remaining time (up to 3 rounds), so they can't cancel containment either.
- Plans with more than 20 approval steps split into sequential cards ("Card 1 of N") sharing one deadline. Every approval card shows its `Correlation` ID so an analyst can jump straight to `SoarAudit_CL` or Application Insights. If posting a card fails, the responder releases its `asked-` lease so another run or retry can ask cleanly.
- One incident can bring more than one card, one for each playbook that wants something. Each lists its own actions and is answered by itself: denying one doesn't deny the others. The cards of a long plan arrive one after another.
- **Cover for leave.** Anyone who might have to answer must be in `SOAR-Approvers` and be able to see the channel the cards are posted to. Add them in Entra, or with `scripts/New-ProtectedGroups.ps1 -ApproverMembers`. Membership is checked when the answer arrives, so it works for cards already waiting. There's no delegation: if nobody answers, nothing is done.
- Time limits: 30 minutes for High incidents, 4 hours otherwise. On timeout nothing happens and the incident is tagged `soar-skipped:timed-out`.
- If Teams doesn't take an approval card, the `approval` workflow tells the responder at once. The run stops waiting, does nothing that needed the approval, and posts a "Nobody decided" card, which for a High incident is emailed to on-call too. Check the workflow's run history; the usual cause is the `teams` connection needing re-authorisation. The next run on the incident can ask again.
- Before approving isolation: check the device isn't a server the business needs, and whether it's on a full-tunnel VPN (it will lose contact with Defender once isolated). The card says so when `enrichment.vpnRanges` in `soar.config.json` lists the VPN's ranges.

## Noise reduction rules (7.10)

Each known-benign rule in `soar.config.json` needs an owner and a `reviewBy` date. A new rule only comments "would have closed" until `dryRunUntil` (default 14 days after `addedOn`). The weekly report lists rules that are past `reviewBy` or within 14 days of it. A rule past `reviewBy` stops closing anything and says so in the comment. Incidents involving a protected identity are never closed.

## JSON playbooks

How they work and how to change them is in [playbooks.md](playbooks.md). When something goes wrong:

- **Stop one now:** set it to `Off` in the client's `playbooks` and merge. It stops within about a minute of being published. If that's too slow, use the kill switch.
- **"A JSON playbook was rejected" alert:** the client's release can't run it, usually because it uses something newer. The other playbooks keep running. Update the client or switch that one off.
- **"Keeping the playbooks from commit ..." in the log:** storage was down, or the published file couldn't be read. The last good playbooks still run. Run `sync-playbooks.yml` for the client.
- **Every action suddenly needs approval:** the comment says the playbook has run too often this hour. Look at what it's matching before raising the limit.

## SOAR operations workbook

Azure Monitor > Workbooks, in the SOAR resource group. It shows what was done, by whom it was approved, how long it took, what was refused, and which playbooks look ready to leave DryRun. The **Every action** table joins `SecurityIncident` to show `IncidentNumber`, `Title`, and `Severity` beside each row, supports live table filtering, and exports to Excel. It reads `SoarAudit_CL`, so a viewer needs read access to the Sentinel workspace.

### Find what was done to an account or device, and why

`SoarAudit_CL.Target` records the Entra Object ID for user containment (`disable-user`, `revoke-sessions`, `confirm-compromised`, `delete-inbox-rule`), the UPN for phishing clickers, the Defender machine ID for device actions, or the grant ID for OAuth revocations. To answer "what was done to this person last week, and why?" in Log Analytics, match both their UPN and Entra Object ID and join `SecurityIncident`:

```kql
let accountUpn = "alice@contoso.com"; // leave "" to match by Object ID only
let accountObjectId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"; // Entra Object ID (leave "" if unknown)
let incidents = SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, IncidentNumber, Title, Severity, IncidentUrl) by IncidentName = tolower(IncidentName)
| project IncidentName, IncidentNumber, Title, Severity, IncidentUrl;
SoarAudit_CL
| where TimeGenerated > ago(7d)
| where (isnotempty(accountUpn) and Target =~ accountUpn) or (isnotempty(accountObjectId) and Target =~ accountObjectId)
| extend IncidentName = tolower(tostring(split(IncidentId, "/")[-1]))
| join kind=leftouter incidents on IncidentName
| project TimeGenerated, IncidentNumber, Title, Severity, Playbook, Action, Target, Mode, Decision, Result, ApprovedBy, ErrorCode, CorrelationId, IncidentUrl
| order by TimeGenerated desc
```

For a device, replace the `where Target =~ ...` line with `| where Target =~ "<Defender machine ID>"`. To trace one approval card or incident comment end-to-end, filter `SoarAudit_CL` (and Application Insights `traces` / `exceptions`) by `CorrelationId == "<id from card or comment>"`.

## Weekly report (7.11)

Posted to Teams (and emailed if `report.emailTo` is set) on the `report.schedule` NCRONTAB, which is in UTC. If it stops arriving, check the Function app's `WeeklyReport` invocations and the post-card workflow's run history.

## Monitoring and alerts

Bicep deploys five Azure Monitor alerts (emailed to `deployment.alertEmailAddresses`) and three Sentinel audit analytics rules (raised as incidents tagged `soar-audit`):

| Alert / Rule | Condition | First response |
|---|---|---|
| `alert-<prefix>-logic-run-failures` (Sev 1) | Any Logic App workflow run fails (5m window) | Open the Logic App run history; check `teams` / `office365` connection status and responder HTTP status |
| `alert-<prefix>-function-exceptions` (Sev 2) | More than 5 Function exceptions in 1h | Query Application Insights exceptions by `CorrelationId` |
| `alert-<prefix>-zero-invocations` (Sev 1) | Sentinel incidents created 4h–30m ago but 0 `IncidentHttpTrigger` calls in 4h (disabled when `handlesIncidents` is `false`) | Check Sentinel automation rules, Logic App runs, `azuresentinel` connection, and Function app health |
| `alert-<prefix>-playbook-rejected` (Sev 2) | Function logged a rejected JSON playbook or unreadable bundle | Check the message in `FunctionAppLogs`; update the client release or turn the playbook off in `soar.config.json` |
| `alert-<prefix>-lock-removed` (Activity Log) | `Microsoft.Authorization/locks/delete` succeeded in the SOAR RG | Verify who removed the `CanNotDelete` lock and why; redeploy to restore locks |
| `SOAR: automation attempted an action on a protected target` (High) | `SoarAudit_CL` row with `ErrorCode == "protected"` | Investigate why a break-glass, admin, or protected device appeared on an incident |
| `SOAR: runaway automation (disables or isolations)` (High) | More than 5 `disable-user` + `isolate-device` actions (`Succeeded` or `DryRun`) in 1h | Consider pressing **Kill switch** immediately and check for noisy rules or mass compromise |
| `SOAR: automated action failed` (Medium) | Any `SoarAudit_CL` row with `Result == "Failed"` | Look up `CorrelationId` and `ErrorCode` in `SoarAudit_CL` and Application Insights |

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Approval card never arrives, or `Nobody decided` says card couldn't be posted (`approval-request-failed`) | `teams` API connection expired/unauthorised, or Teams outage | Check `approval` workflow run history and re-authorise `teams-<logicApp>` in Azure Portal. Priority incidents still email `onCall.emailTo`. The kit releases its `asked-` lease so a retry can ask again once Teams recovers |
| `post-card` returns `502 TeamsPostFailed` | Teams channel post failed while Office 365 email fallback may still have succeeded | Re-authorise `teams-<logicApp>`. Retries will not duplicate the on-call email (tracked separately by `:email` idempotency key) |
| Approval callback returns `404 No running orchestration` | Late approval arrived after the timeout expired (or the run already completed) | No action was taken. Check the incident (`soar-skipped:timed-out`) and perform containment manually in Defender or Entra if still required |
| Same approval submitted twice on a multi-card plan | Teams/Logic App redelivered an answer for Card 1 | Safe by design: each callback carries `cardId` (`1.1`, `2.1`, etc.); duplicate answers for Card 1 are discarded and never approve Card 2 |
| Actions refused with `soar-skipped:guard-error` or failing with `403` | Missing Microsoft Graph or Defender app role (or Graph/Defender outage) | Guards fail closed on doubt. Run `./scripts/Test-AppRoles.ps1` to identify missing roles, then have a client admin run `./scripts/Grant-AppRoles.ps1` through PIM |
| Actions delayed or failing with `429` | Microsoft Graph or Defender request throttling | The responder retries `429` automatically honouring `Retry-After` (up to 4 retries) without tripping the circuit breaker. If throttling outlasts retries, failed actions are reported and can be retried or performed manually |
| Deployment stops with `The kill switch is on` | Level 1 kill switch (`SOAR_KILL_SWITCH` app setting) is active | Intended protection so an update cannot re-enable automation mid-incident. Restore normal mode with `Set-KillSwitch.ps1` or run `deploy-client.yml` with `clear_kill_switch` checked |
| Update or rollback fails validation on `params.*.bicepparam` or a setting | Client environment runs an older release whose schema/Bicep lacks a newer setting | Run `scripts/Set-ClientRelease.ps1` to bring the matching parameter file from the target release, and set `updates.pause` in `release.json` when rolling back ([gitops.md](gitops.md#automatic-updates)) |

## Security, data handling and known limits

Full architecture and threat analysis are in [architecture.md](architecture.md#14-data-state-and-retention) and [threat-model.md](threat-model.md). Key production properties:

- **Least privilege and isolation:** Every client runs in its own tenant, subscription, resource group, and VNet with no shared runtime. Runtime (`id-soar-responder`), trigger (`la-soar-*`), and deploy (`gh-deploy-<client>`) identities are separate; Graph and Defender roles are granted only for enabled quick wins/playbooks by a client admin via PIM.
- **No secrets in Git, config, or logs:** `soar.config.json` and `release.json` hold IDs only; `Test-ClientConfig.ps1` (in CI) and `ConvertTo-AppSettings.ps1` (at deploy time) refuse secret-shaped values without printing them. The only runtime secrets are the two Logic App callback URLs, stored in Key Vault (set-only for the deploy identity) and never logged.
- **Fail closed on doubt:** Protected-identity, protected-device, allowlist, approver, and pilot checks all fail closed if Graph/Defender cannot be reached, returns `403`, or omits required fields. Unseen phishing reports stay open (`phishing.closeClean: false`).
- **Data retention:** `SoarAudit_CL` (incident ID, playbook, action, target, decision, approver, outcome, correlation ID, Git SHA — no email bodies or secrets) is kept in the client's Sentinel workspace (90 days interactive, 730 days total). Application Insights telemetry is kept 30 days inside the SOAR resource group. Incident payloads stay inside the client's storage accounts (Durable state and Logic App run history).
- **Known limits:**
  - Human-in-the-loop by design for high-impact actions (disable user, isolate device, user escalation, OAuth revoke, inbox rule delete); sender blocking stays manual (DESIGN.md D2).
  - Fan-out caps (default 5 users, 10 devices, 20 indicators) convert bulk Auto actions to Approval; approval cards split at 20 steps; JSON playbooks are capped at 20 steps and 1,000 lookup rows.
  - PIM for Groups eligibility (eligible to join a role-assignable group, not yet active) is not visible without an extra permission (`threat-model.md` R11); add those users to `SOAR-Protected-Identities` or `upnPatterns`.
  - Logic App Standard host storage keeps shared key enabled for Azure Files content share (`threat-model.md` R3); public network access is disabled on private tiers.
  - Private GitHub repositories need Pro/Team for `main` branch protection and Enterprise for environment required reviewers ([gitops.md](gitops.md#what-it-needs-from-github)).
  - `Azure.Monitor.Query` `1.7.1` is marked Legacy on NuGet (0 known vulnerabilities; replacement split packages are tracked for a later update).
  - The pilot group is applied when a card is planned, so changing it doesn't change a card already waiting. The mode and the action switches are read when an action runs: use the [kill switch](#kill-switch) to stop a waiting card.
  - Fan-out caps count one incident at a time. The "runaway automation" rule is what counts across incidents.
  - Actions that act once, such as revoking sessions, count as done for 4 hours, and ones somebody can reverse by hand for 24 (DESIGN.md 9.4).
  - Undo reverses what the kit did, even if somebody has since wanted the same by hand, for example disabling a leaver's account. Only what the kit's own runs ask for is noticed.
  - Before going back to an earlier release, answer or let time out the cards that are waiting: an earlier release may check less when they're approved.
  - An approved undo is checked against a note of which incidents have asked for the same. Two of them writing that note in the same instant can keep only one (DESIGN.md C31). When several incidents hit one account at once, check the incidents before approving an undo.
  - Real-tenant items still to verify before first live client enforcement are listed in [tenant-tests.md](tenant-tests.md) and summarized in [verification.md](verification.md).

## Handing a client over

The new person needs: access to the client (the Lighthouse or GDAP groups, and PIM), the deployment repository and its environment approvals, membership of `SOAR-Approvers` and the Teams channel if they're to answer cards, and to know where the [kill switch](#kill-switch) is. Nothing is kept on one person's machine except the runner's SSH key.

Change what points at a person in `soar.config.json`, and merge: `onCall.emailTo`, `report.emailTo`, `deployment.alertEmailAddresses`, `deployment.onCallOwnerObjectId` and the `owner` of each known-benign rule. Check the members of the approver, protected and pilot groups, and the break-glass accounts.

| What | When it stops working | What to do |
|---|---|---|
| `teams` and `office365` connections | The service account's password or sign-in rules change, or its licence goes. Cards stop, and the Logic App run-failure alert fires | Authorise both again ([deployment.md section 5](deployment.md#5-grant-api-permissions-client-admin-through-pim)) |
| Callback URLs of the `approval` and `post-card` workflows | They don't expire. Change them if one may have been seen | First answer or let time out the waiting approval cards: their answers would be lost. [Regenerate the access key](https://learn.microsoft.com/en-us/rest/api/appservice/workflows/regenerate-access-key) of both workflows, primary and secondary, then run `deploy-client.yml`, which stores the new URLs. No cards go out in between |
| Runner's SSH key | It belongs to whoever created the VM | Replace the runner with the new key ([deployment.md section 3](deployment.md#3-runner)) |
| Indicators the kit added | After `indicators.expiryDays` (30) | The weekly report lists the ones about to end |

The deployment signs in with GitHub OIDC and the services use managed identities, so there are no client secrets or certificates to renew.

## Quarterly review

- Membership of `SOAR-Protected-Identities` and `SOAR-Approvers`
- Allowlists and protected device tags and groups
- Indicators created by the kit that should be removed. The weekly report lists the ones that end within a week
- Logic App Teams connection health (service account password and MFA). "Cards not posted" in the weekly report is the sign it has gone
- Data connectors and automation rules listed under "Failing or silent" in the weekly report
- Rules and JSON playbooks still in DryRun (the workbook lists them)
- Updates paused in `clients/*/release.json`, and why
