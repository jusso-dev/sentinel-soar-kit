# Runbook

Shared runbook for every client deployment (DESIGN.md section 15). Client-specific values (resource names, groups, approvers) are in `clients/<name>/soar.config.json` and `ONBOARDING.md`.

Status: matches the code and Bicep as built. Not yet exercised against a real tenant; confirm resource names and steps during the first dev-tenant deployment. Deployment and onboarding are in [deployment.md](deployment.md).

## Kill switch

Fastest first (DESIGN.md 9.3).

Use `scripts/Set-KillSwitch.ps1` for all three levels. It shows the impact, asks for confirmation, and supports `-WhatIf`.

```powershell
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Mode Off                         # level 1
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Action IsolateDevice -Enabled $false
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Level AutomationRules -Mode Off   # level 3a
./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Level LogicApps -Mode Off         # level 3b
```

A kill switch set this way lasts until the next deployment, which re-applies `mode` from `soar.config.json`. Change the config too if it should stick.

1. **App setting.** Set `Soar__Mode` on the Function app:
   - `Off`: nothing runs, no cards, no incident comments.
   - `DryRun`: enrichment, decisions, audit and comments; no response API calls.
   - `ApprovalOnly`: every action needs a Teams approval.
   - `Enforce`: normal running.

   Setting names are case-insensitive. Deployments write them in the config's camelCase (`Soar__mode`); the script reuses whichever casing is already there.

   The mode is read on every action, so an orchestration already waiting for approval also stops: the approved action is recorded as `Disabled`.

2. **One action only.** `Soar__Actions__<Key>__Enabled=false`, where `<Key>` is `RevokeSessions`, `DisableUser`, `ConfirmCompromised`, `ForcePasswordChange`, `IsolateDevice`, `RunAvScan`, `CollectPackage`, `BlockIndicator`, `SoftDeleteEmail`, `DeleteInboxRule`, `RevokeOauthGrant`, `CloseIncident` or `NotifyTeams`. To turn off a whole quick win, set it to `false` under `quickWins` in `soar.config.json` and redeploy.

3. **Disable the automation rules** in Sentinel, then **disable the Logic App workflows**.

## Rolling back an action

Each action's audit row in `SoarAudit_CL` has the target, the correlation ID and, where there is one, the external ID.

```kusto
SoarAudit_CL
| where CorrelationId == "<correlation id from the incident comment>"
| project TimeGenerated, Action, Target, Decision, Result, ApprovedBy, ErrorCode
```

| Action | Rollback |
|---|---|
| `revoke-sessions` | None. The user signs in again. |
| `disable-user` | Re-enable the account (`accountEnabled: true`). |
| `confirm-compromised` | Dismiss user risk once cleared. |
| `isolate-device` | Release from isolation in the Defender portal, or the `unisolate` API. |
| `run-av-scan`, `collect-package` | None needed. |
| `block-indicator` | Delete the indicator by the ID in the audit row's result, or let it expire (default 30 days). |
| `soft-delete-email` | Remediate again with `moveToInbox`. Also recoverable by the user and admin. |
| `force-password-change` | None. The user sets a new password at next sign-in. |
| `delete-inbox-rule` | Recreate it by hand. The deleted rule's definition is in the audit row's message. |
| `revoke-oauth-grant` | Re-create the grant (the action's rollback does this from the audit row). |
| `close-incident` | Reopen the incident in the portal. Noise-reduction closes say which known-benign rule matched. |

Each action class also implements its rollback in code (`RollbackAsync`), audited as `<action>:rollback`. There's no operator trigger for it yet.

## Incident tags

| Tag | Meaning |
|---|---|
| `soar-dryrun` | Ran in DryRun |
| `soar-actioned` | At least one action succeeded |
| `soar-approved-by:<upn>` | Who approved |
| `soar-failed` | At least one action failed. Check the comment and `SoarAudit_CL`. |
| `soar-skipped:protected` | A protected identity or device was hit. **Look now.** |
| `soar-skipped:timed-out` | Nobody approved in time. No action taken. |
| `soar-skipped:denied` | An approver said no |
| `soar-skipped:not-approver` | The response came from someone outside `SOAR-Approvers` |
| `soar-skipped:self-approval` | Someone tried to approve an action on their own account |
| `soar-skipped:allowlisted` | Indicator on the client allowlist |
| `soar-skipped:already-pending` | The same Defender machine action was already pending |
| `soar-clean` | Phishing report judged clean (7.1) and closed as false positive |
| `soar-breakglass`, `soar-privileged-role`, `soar-oauth-consent` | Set by the 7.7, 7.8 and 7.9 analytics rules. Break-glass and privileged-role incidents get a priority card. |
| `soar-skipped:guard-error` / `misconfigured` | The guard couldn't complete, so the action was refused. Check Graph or Defender health and the config. |

## When a protected target is hit

The responder refuses the action and tags `soar-skipped:protected`. Treat it as High:

1. Read the incident and the enrichment comment.
2. If it's a break-glass account, follow the client's break-glass procedure. A break-glass sign-in is either an emergency or a serious compromise.
3. Any containment on a protected identity or device is a manual decision by a named person.
4. Check the account or device is still in the protected group or tag it should be in.

## Approvals

- Only members of `SOAR-Approvers` can approve. The responder checks this itself; the Teams card alone isn't trusted.
- You can't approve an action on your own account.
- Time limits: 30 minutes for High incidents, 4 hours otherwise. On timeout nothing happens and the incident is tagged `soar-skipped:timed-out`.
- If an approval card never appears: the approval workflow can't report a failed Teams post back to the responder (the card post and the wait for a response are one step), so the orchestration keeps waiting until the time limit and then skips with `soar-skipped:timed-out`. Check the Logic App's `approval` workflow run history and the Logic App run-failure alert; the usual cause is the `teams` connection needing re-authorisation. Notify and report cards don't have this gap: the post-card workflow returns an error when the Teams post fails, and the responder records the failure.
- Before approving isolation: check the device isn't a server the business needs, and whether it's on a full-tunnel VPN (it will lose contact with Defender once isolated).

## Noise reduction rules (7.10)

Each known-benign rule in `soar.config.json` needs an owner and a `reviewBy` date. A new rule only comments "would have closed" until `dryRunUntil` (default 14 days after `addedOn`). A rule past `reviewBy` stops closing anything and says so in the comment. Incidents involving a protected identity are never closed.

## Weekly report (7.11)

Posted to Teams (and emailed if `report.emailTo` is set) on the `report.schedule` NCRONTAB, which is in UTC. If it stops arriving, check the Function app's `WeeklyReport` invocations and the post-card workflow's run history.

## Quarterly review

- Membership of `SOAR-Protected-Identities` and `SOAR-Approvers`
- Allowlists and protected device tags and groups
- Indicators created by the kit that are about to expire or should be removed
- Logic App Teams connection health (service account password and MFA)
- Rules still in DryRun
