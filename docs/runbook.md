# Runbook

Shared runbook for every client deployment (DESIGN.md section 15). Client-specific values (resource names, groups, approvers) are in `clients/<name>/soar.config.json` and `ONBOARDING.md`.

Status: matches the code and Bicep as built. Exercised in the dev tenant (tier `none`, no Defender licences; see [dev-testing.md](dev-testing.md)); confirm private-network and Defender-licensed steps during the first client onboarding. Deployment and onboarding are in [deployment.md](deployment.md).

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
- Plans with more than 20 approval steps split into sequential cards ("Card 1 of N") sharing one deadline. If posting a card fails, the responder releases its `asked-` lease so another run or retry can ask cleanly.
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

Azure Monitor > Workbooks, in the SOAR resource group. It shows what was done, by whom it was approved, how long it took, what was refused, and which playbooks look ready to leave DryRun. It reads `SoarAudit_CL`, so a viewer needs read access to the Sentinel workspace.

## Weekly report (7.11)

Posted to Teams (and emailed if `report.emailTo` is set) on the `report.schedule` NCRONTAB, which is in UTC. If it stops arriving, check the Function app's `WeeklyReport` invocations and the post-card workflow's run history.

## Quarterly review

- Membership of `SOAR-Protected-Identities` and `SOAR-Approvers`
- Allowlists and protected device tags and groups
- Indicators created by the kit that should be removed. The weekly report lists the ones that end within a week
- Logic App Teams connection health (service account password and MFA). "Cards not posted" in the weekly report is the sign it has gone
- Data connectors and automation rules listed under "Failing or silent" in the weekly report
- Rules and JSON playbooks still in DryRun (the workbook lists them)
- Updates paused in `clients/*/release.json`, and why
