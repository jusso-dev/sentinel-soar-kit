# Changelog

What changes for the people who run the kit. The newest release comes first. A release takes its notes from the section named after its tag, or from **Unreleased** when there isn't one, so rename that section when you tag (`docs/deployment.md`).

## Unreleased

### Added

- **Teams cards, escalation emails, and Sentinel incident comments (`SoarCards` and `IncidentCommentBuilder`):**
  - Added single-target **Open user in Entra** and **Open device in Defender** portal quick-link buttons to Teams approval and notification cards (validated against GUID and 40-character hex Defender machine IDs, within Teams' 6-action limit), and validated Entra/Defender **Quick links** plus an action outcome count summary (`N succeeded, N failed, N skipped`) to Sentinel incident comments for faster triage and shift handover.
  - Surfaced threat intelligence matches, playbook KQL lookup results, email authentication verdicts, flagged attachment activity, user job titles, and device health/VPN status on Teams cards and SOC escalation emails (`NotifyHtml`, omitted for `NotifyKind.Playbook` emails that may go outside the SOC), and included device VPN addresses in Sentinel incident comments.

### Fixed

- Related incidents missed alerts whose account had no Entra object ID. Since 1 July 2026 Microsoft Sentinel stores an analytics rule's account as the part before the @ in `Name`, with the domain in `UPNSuffix`, so those accounts never matched. Related incidents now compare every identifier on an alert's entities, including `Name@UPNSuffix` and the new `UserPrincipalName` field.

## v0.1.2

> **Licence notice:** No licence has been granted yet (all rights reserved). Choosing a licence remains with the repository owner; do not redistribute or deploy outside authorised evaluation until a licence is added.

Patch release for what approvers see and what undo does.

### Do this when you update

- Before going back to v0.1.1, answer or let time out the approval cards that are waiting. v0.1.1 doesn't check, when an undo is approved, whether another incident has asked for the same since.

### Fixed

- An undo card that was open while the same account or device came up in another incident could still be approved, and it then lifted the containment the new incident had just asked for. Approving it now does nothing for that action, says so, and asks for the undo to be run again, which names the other incident.
- A very long name on an inbox rule or an app could push the forwarding address or the permissions off an approval card, leaving only the name to decide from.

### Documented

- How to set up your own deployment repository and bring a newer release into it ([deployment.md](docs/deployment.md#your-deployment-repository)). Merge a release with a merge commit: after a squash merge `release.yml` refuses the tag.
- Everything to delete when a client leaves the kit, including what's outside its resource group ([gitops.md](docs/gitops.md#removing-or-renaming-a-client)).
- Handing a client over, what stops working or needs rotating, cover for approvers on leave, and more known limits ([runbook.md](docs/runbook.md#handing-a-client-over)).

## v0.1.1

> **Licence notice:** No licence has been granted yet (all rights reserved). Choosing a licence remains with the repository owner; do not redistribute or deploy outside authorised evaluation until a licence is added.

Patch release hardening phishing near-copy hunting, non-MDE/non-Entra-ID-P2 client onboarding, approval/undo cards, and operations audit visibility.

### Fixed

- **Phishing near-copy search (`EmailEnrichmentSource` & `HuntingQueries.EmailCopies`):** Excluded shared-service domains (`microsoft.com`, `sharepoint.com`, `aka.ms`, etc.), empty-file hashes, and allowlisted file hashes from near-copy matching (while still checking them against threat intelligence), and ordered exact reported copies and same-sender/subject campaign copies ahead of loose near-copies before `| take`. Prevents a phish carrying common Microsoft links or empty attachments from crowding out real copies or pulling unrelated corporate emails onto the approval card.
- **Clients without Defender for Endpoint or Entra ID P2 (`Get-PermissionMap.ps1`, `DecisionEngine`, `PlaybookPlanner`):** When `licences.defenderForEndpointPlan` is `0`, `Get-PermissionMap.ps1` (used by `Grant-AppRoles.ps1` and `Test-AppRoles.ps1`) now omits all `WindowsDefenderATP` app roles instead of failing against tenants without a Defender for Endpoint service principal, and both built-in and JSON playbooks skip Defender `block-indicator` steps. When `licences.entraIdP2` is `false`, `Get-PermissionMap.ps1` omits Identity Protection roles (`IdentityRiskyUser.*`, `IdentityRiskEvent.Read.All`).
- **Approval and undo cards (`SoarCards`, `UndoPlanner`, `WorkflowServices`):** `respond-undo` approval cards no longer display the manual `"Block the sender"` PowerShell command, now resolve user UPNs best-effort so accounts are named even when the incident only carries an Entra Object ID, and every approval card now displays its `Correlation` ID for direct lookup in `SoarAudit_CL` and Application Insights.
- **Operations workbook and audit queries (`infra/workbooks/soar-operations.json`, `docs/runbook.md`):** The **Every action** workbook table now joins `SecurityIncident` to display `IncidentNumber`, `Title`, and `Severity` alongside each audit row, and `docs/runbook.md` includes a copy-paste KQL query to trace everything done to an account or device and why.

## v0.1.0

> **Licence notice:** No licence has been granted yet (all rights reserved). Choosing a licence remains with the repository owner; do not redistribute or deploy outside authorised evaluation until a licence is added.

First packaged release of the Sentinel SOAR kit (`soar-responder`, `main.json`, `soar-workflows`, `soar-cli`, `release-manifest.json`, and `SHA256SUMS`). Verified locally with stand-ins and in a dev tenant without Defender licences; see [docs/verification.md](docs/verification.md) and [docs/tenant-tests.md](docs/tenant-tests.md) for what still requires real-tenant testing before client enforcement.

### Do this when you update

- Set `phishing.closeClean` to `false` in `soar.config.json`, unless the client wants phishing reports closed without anybody looking. The template used to set it to `true`.
- Set `onCall.emailTo` in `soar.config.json`. Every priority card is emailed there as well, even when Teams is down. Until it's set, an expired Teams connection can still keep a break-glass sign-in quiet.
- Turn on auditing and health monitoring in the client's Sentinel settings. The weekly report needs it to name data connectors that have stopped working.
- If the client has a full-tunnel VPN, list its ranges in `enrichment.vpnRanges`.
- Run `scripts/Test-ClientConfig.ps1`. It now refuses an address range the kit can't read, such as `10.0.0` or `10.0.0.0/33`. Those used to be ignored, so the address wasn't on the allowlist. It also refuses a domain written like `*.acme.example` (write `acme.example`, which covers its subdomains), `24:00:00` for a day (that was read as 24 days; write `1.00:00:00`), dates that don't exist, unknown time zones, schedules and email addresses that can't work, and a network too small for its tier (`strict` needs a /23).
- Copy `params.pilot.bicepparam` and `params.prod.bicepparam` from `clients/_template` again if `scripts/Test-ClientConfig.ps1` asks for it. They hold nothing to edit, but an older copy doesn't read newer settings. One without `handlesIncidents` made pilot and prod both handle every incident, whatever `deployment.incidentsHandledBy` said.
- If a test tenant uses `network.tier: none`, add `network.testTenant: true` to its config. That tier has public endpoints, and used to pass the config check for any client. It's refused now without that line.
- Deploying a runner now needs `runnerRepoUrl`, the URL of your private deployment repository. It used to register to the kit's own repository, which is public now: a stranger's pull request could have run on a machine inside a client's network.
- Have a client admin run `scripts/Grant-AppRoles.ps1` again. `enrichmentComment`, `riskySignIn`, and JSON playbooks that look at the user, need one new Graph role, `IdentityRiskEvent.Read.All`. The pipeline's role check fails until it's granted.

### New messages in Teams

- **An incident involves a protected account or device.** The kit refused to act, so a person has to. Always in the priority channel.
- **Not everything was done.** An action failed, its target couldn't be checked against the protected list, or Defender accepted it and hasn't confirmed it.
- **Nobody decided.** An approval ran out of time, its card couldn't be posted, or only people who can't approve answered.
- **The kit acted on an incident and couldn't comment on it.** Sentinel didn't take the comment, so the card lists what was done. It goes to the SOC channel.

The second and third go to the priority channel for a High incident and the SOC channel otherwise. An incident that keeps gaining alerts gets the same card once. `actions.NotifyTeams` switches them off, together with every other notification.

### Added

- `Test-ClientConfig.ps1` now rejects secret-shaped values (JWTs, SAS signatures, storage keys, private keys, Entra client secrets and GitHub tokens) across all of `soar.config.json` and `release.json` in CI before a pull request can merge, without printing the value.
- Expanded production documentation in `docs/deployment.md` (complete settings reference and per-permission justification), `docs/runbook.md` (daily use, monitoring alerts, troubleshooting, data handling and known limits) and `docs/verification.md` (test and scan evidence).
- Cards and incident comments say why a user is at risk: the type, level, time and place of ID Protection's detections in the last 30 days. This needs Entra ID P2.
- Isolating a device, restricting its apps and quarantining a file are checked after 1, 5 and 15 minutes, and a second comment on the incident says whether they took effect. One that failed can be tried again by a later alert. Releasing a device is checked too, and undo offers it again if it failed.
- Approval cards say how many devices have had a file in the last 30 days, and warn when a device to be isolated is on the VPN.
- People who opened a phishing attachment that was flagged are followed up like people who clicked a link, and the card names the devices.
- The weekly report names data connectors and automation rules that are failing, counts cards that couldn't be posted, lists known-benign rules that need a review, and lists the kit's Defender blocks that end within a week.
- JSON playbooks can act on `usersWhoOpened`, and check `incident.usersWhoOpenedCount` and `incident.fileDeviceCount`. The `malicious-file` playbook sends a priority card when the file is on five devices or more.
- A library playbook, `compromised-sender`, for a user whom Exchange Online stopped sending, or whose mailbox sends far more than usual.
- `soar check <file>` checks one playbook, and `soar check --json` prints the results for scripts.
- The incident comment links to the Defender action centre.

### Fixed

- A phishing report was closed as a false positive when nothing was found against the mail. A phish from a new domain passes all of those checks, and users report the mail Defender missed. Such a report now stays open, tagged `soar-clean`, for a person to look at.
- Approval cards and incident comments named users and devices only by their ID, so an approver couldn't tell whose account they were disabling. They show the sign-in name, device name or mail subject as well, and the comment says whose mailboxes an email was removed from.
- Switching a playbook off didn't stop what was already waiting on an approval card: approving it still acted. Nothing happens now, and a card tells the approver. The same goes for a quick win.
- The comment on a pull request showed a deleted setting as "not set". It now says what applies instead, warns that a quick win taken out of the list is on, and warns when the pilot limits are removed.
- With two changes to one client merged close together, or an old GitOps job run again, the older settings or playbooks could go live over the newer ones, until the next scheduled run. An older commit never replaces a newer one now. If you call `deploy-client.yml` from a workflow of your own, give it `deployments: read`.
- When a deployment failed halfway and the change was then taken back in Git, GitOps said that what's live matched and did nothing, though the failed deployment may already have changed the mode or the release. It deploys the old state again now.
- Deleting a client's files said nothing about the kit still running in that tenant. The comment on the pull request warns now, and `docs/gitops.md` says how to remove a client.
- A client on an older release, for example production while pilot tries a new one, could fail the pull request check for having the right files, and the fix it suggested stopped that client's next deployment. The check now compares each environment with the release it runs, and says when a setting is too new for it. Changing the release with `Set-ClientRelease.ps1`, or by automatic update, brings the matching parameter file along.
- `Test-ClientConfig.ps1` accepted email addresses the responder can't read, such as `<soc@acme.example>` or one with a full stop at the end. The responder leaves those out, so on-call got no email. They're refused now. Run the script again for your clients.
- The weekly report and the workbook could count an action twice, when its audit row arrived twice or the kit restarted just after it. Deploy the workbook as well for this.
- The playbook builder said "Nothing to fix" when a step or lookup was removed that a test still expected, and the pull request check then failed. It says so now, and has a button to remove the tests.
- If the kit restarted just after isolating a device, it called that "already done" and never checked whether it took effect. It does now.
- When one approved action failed at once and Defender reported minutes later that another, such as an isolation, had failed too, only the first got a card. Both do now.
- If the kit restarted while it was checking whether an isolation, app restriction or quarantine took effect, a failure could go unreported, so nobody knew the device wasn't contained. It's reported now.
- An incident could get the same comment twice when Sentinel's answer to the first got lost.
- Approving a card after somebody had closed the incident as a false positive or benign still disabled the account or isolated the device. It isn't done now, and a card tells the approver. Undo works on closed incidents as before.
- Pressing the Kill switch button a second time, for example for Off after ApprovalOnly, could wait over an hour if a deployment was running. The newer press now takes over straight away.
- `New-ResponderAppRegistration.ps1` printed the settings to paste into `soar.config.json` with stray backslashes instead of quotes.
- The `token-theft` playbook's card said the user had been signed out, even in DryRun, before an approval, or for a protected account the kit never touches. It now points to the incident's comment, which says what was done. The `ransomware` card no longer assumes there's an approval to give.
- With `amplsIncludeSentinelWorkspace` set to `false`, the responder couldn't query the client's Sentinel workspace at all, so it had no threat intelligence and no related incidents.
- The plain-English comment on a pull request said nothing about a client's infrastructure parameters, and only that a setting changed. It now lists each value that changed, and warns when a client's mode is lowered, a quick win is switched off, or the network, on-call or break-glass settings change.
- A card could be too big for Teams when names on it were long and not in Latin letters, and whoever took over a mailbox chooses the names of its inbox rules. The approval was then never asked for. Cards leave out background details to fit, and say so. The actions are always all there, on more cards if need be.
- Teams cards and emails name the first five accounts and devices, and now say how many more there are.
- A change request could protect `*@contoso.com`, which is everyone, or stop blocking a domain where anyone can get a site, such as `azurewebsites.net`. Both are refused now. Someone who does mean it can still edit `soar.config.json`.
- If incidents stop reaching the kit, on-call hears within about five hours. The alert used to wait for a whole day without a single call.
- A quick win that a client's config doesn't mention is on, but `Grant-AppRoles.ps1` and the deployment's role check took it for off. Its actions then failed for lack of permission, and nothing said why. Run `Grant-AppRoles.ps1` again if a config leaves any out, or set those to `false`.
- The deployment smoke test sent the SOC a Teams card about a High incident that didn't exist, the first time a client was deployed. It sends none now.
- A deployment stops if a release's tag was moved to another commit after the release was built. It used to mix the two.
- In JSON playbooks, a lookup's row count stopped at 50, so "at most 100 rows" was true however many there were. Rows are counted up to 1,000 now, and a playbook that compares with more is refused.
- The runaway automation alarm looked at separate one-hour blocks, and counted disables and isolations apart. It could miss a burst, or raise it up to an hour late. It now looks at the last hour every 15 minutes, and counts both together. Deploy the analytics rules for this to take effect.
- In JSON playbooks, `email.isMalicious` and `email.threats` read only the alert, which has no verdict when a person reported the email. They now use Defender's mail tables too, and are unknown rather than "no" when neither has a verdict. A playbook that uses them looks up the email first.
- In JSON playbooks, an account past the lookup limit read as having no sign-ins and no failures. Its `signIns` facts are unknown now, so a condition on them asks a person, or skips the step, as it says in the playbook.
- Somebody who chose "Continue anyway" on the Safe Links warning was counted as blocked, so nobody followed them up. They're now treated like anyone else who reached the page, and the comment says they went past the warning.
- In a large phishing campaign, people who clicked could be left out without a word: only the first 200 messages and 500 clicks were looked at. Every copy is now looked at, whoever reached the page comes first, and it says so if there are too many to list.
- A mailbox Graph can't see, such as an on-premises one, was reported as having no suspicious inbox rules. It's now named as not checked. One mailbox that can't be read also no longer hides what was found in the others.
- An inbox rule that hides mail from chosen senders in the RSS or Conversation History folder is now called suspicious. Before, it was only noticed when it also had a fraud keyword or hid every message. The card also says whose mail a rule is about.
- When a plan needs several approval cards, an answer that arrived twice could also approve the next card. Each answer now counts only for its own card. Deploy the workflows with the Function app for this to take effect.
- When Defender put a phish and an unrelated message on one incident, both were deleted without asking. Now only the malicious message and its copies are, and the other one needs an approval. The same goes for JSON playbooks.
- An incident that began as Low, or as Medium at night, and turned High later never got a Teams card. It does now, if it had none. Deploy the automation rules for this to take effect.
- A repeat of an incident never got a Teams card, even when the first one came at night and got none either. It gets one now, unless somebody was told about the first.
- Removing an email from close to 1,000 mailboxes, the most `phishing.maxCopies` allows, couldn't be undone with the undo playbook: the record of who had it was too long to save.
- One broken character in a title or a mail subject made the kit reject the whole incident. The character is replaced now, and the incident is handled.
- The runbook said a deleted inbox rule's definition and an indicator's ID were in the audit table. They're in the kit's comment on the incident.
- Approvers are no longer asked about actions the kit would refuse anyway, such as disabling a protected account. The refusal is reported straight away.
- A phishing report is only called clean when the sender's address, every link and every attachment were checked, and when every click says who it was. Before, a link to a bare IP address, a link past the 50th, a sender with a bad address, or a click without a name could be missed.
- Threat intelligence lookups stopped after 200 values. The rest looked clean.
- An unreadable reply from Graph or Defender could read as "not protected". It now refuses the action.
- Disabling a user could be skipped as "already disabled" when Graph left out whether the account was enabled.
- Switching off the automation rules stopped at the first one that failed. It now tries them all and says which are still on.
- The app role check could pass after reading only part of the list.
- The operations workbook no longer counts an action that Defender accepted and then didn't carry out. The weekly report already left those out.
- In the playbook builder, changing a step that asks when unsure into a Teams card no longer leaves an error the page couldn't clear.
- `New-ProtectedGroups.ps1` and `New-ResponderAppRegistration.ps1` could stop halfway the first time, because Entra takes a moment to find a group or app that was just made. They now wait and try again.
- The starter template for a new action's tests was empty. It has the three tests the guide describes.
- The playbook builder said "Nothing to fix" about a playbook with a misspelt setting, such as `whne` for `when`, and showed the step as one that always runs. It now names the setting, as the pull request check does.
- A client whose `soar.config.json` leaves out `quickWins`, which means all of them are on, couldn't be deployed. For a client you already have, copy the `quickWins` line from `clients/_template/params.prod.bicepparam`.
- The Graph sign-in in the deployment guide left out reading users, so `New-ProtectedGroups.ps1` couldn't look up the members it was given.
- The runbook and the design pointed at an `ONBOARDING.md` for each client that didn't exist. The client template has one now, with the questions to ask and the checklist.
- In a tenant without Entra ID P2, an administrator could look like an ordinary user if the kit's permission to read roles was missing: Graph then lists the role with its ID left blank, and the blank was skipped. User actions are refused now until it can tell.
- A playbook's KQL could still read another workspace with `resource()`, with a quoted name such as `['workspace']('x')`, or with an invisible character in the right place. All of it is refused now, by the builder, the pull request check and the responder.
- A name pasted from Teams or Word can carry a character nobody sees, and then it matches nothing: a protected account wasn't protected. The change request form drops such characters, and `Test-ClientConfig.ps1`, the playbook builder and the playbook check refuse them. Run `Test-ClientConfig.ps1` on the clients you have.
- Text on an incident comment or in an email could show back to front, if an attacker put a character that does that in, say, the name of an app. Teams cards already took those out; comments and emails do too now.
- A phishing report could be closed as clean when its links hadn't been checked: when Defender hadn't listed them yet, or answered without a list. It isn't any more, and the comment says what wasn't checked.
- The full address of every link in a reported mail is compared with threat intelligence now. Before, only its domain was, so a known phishing page on a shared host, or on a domain on your allowlist, wasn't noticed.
- In JSON playbooks, `incident.threatIntelMatch` was "no" even when an address, link or file hash on the incident couldn't be read and so was never looked up. It's unknown then. The `close-informational` playbook closes incidents on that "no".
- An incident is no longer closed when Sentinel doesn't say how many alerts it has now, or how severe it is. That used to count as "nothing changed".
- An inbox rule that moves mail about invoices or payments to a folder Graph can't name is called suspicious now. It was taken for a harmless folder.
- The comment says so when somebody on a consent incident isn't in Entra ID and wasn't checked, and when there were too many accounts to look up the roles and risk of all of them.
- In JSON playbooks, `incident.fileDeviceCount` was 0 for a file on one of the incident's own devices when Defender had no events for it. It's unknown then.
- While Microsoft was throttling the kit, an approved action could be reported as failed without ever being sent. The HTTP library counted "slow down" as a fault and held back every call for a few seconds. It doesn't any more, and a call that was held back is tried again.
- If the answer to disabling an account or to a device action got lost, or the app restarted at that moment, the kit called it failed or "already disabled", though it had just been done, and undo didn't know about it. It now looks for its own work and reports it.
- Isolating, scanning, restricting and releasing a device, collecting its evidence and quarantining a file sent Defender `comment` where it documents `Comment`, and the same for the other names. Defender's names are case-sensitive, so it could refuse every one of them.
- Undo called a block that had expired, or that somebody had deleted, a failure, and offered it again every time. It's off the list now.
- If the answer to an undo got lost, it was called failed, and for a device a second try was refused too. The kit now looks whether it was done.
- When Defender won't release a device because it's off and hasn't been isolated yet, undo cancels the waiting isolation or app restriction. Before, it failed, and the device was isolated when it came back.
- A phishing report could be closed as clean when Defender listed an attachment without its hash, or a link without its address. It counts as not checked now.
- Mail that was put back in the inbox, by undo or by an administrator, counted as removed. If the same phish was reported again, that copy was left where it was and nobody was told.
- Hunting results are read whichever way Microsoft writes the column names. Its documentation shows both `Timestamp` and `timestamp`.
- Library playbooks didn't recognise some of Microsoft's own alert names, so they wouldn't have run: `token-theft` for "Attacker in the Middle" and the Primary Refresh Token alert, `password-spray` for "password-spray associated IP address", `mfa-fatigue` for "Suspicious MFA authentication approval", `data-exfiltration` for Defender for Cloud Apps' unusual downloads, access and sharing, and `ransomware` for "File backups were deleted".
- Copies of a phish in the Junk folder were left out: the comment didn't count them, they weren't removed, and people who clicked in one weren't followed up. They're treated like the ones in the inbox now, so `phishing.maxCopies` can be reached sooner.
- If the answer to deleting an inbox rule got lost, the kit called it failed, and the rule's definition, which an administrator needs to recreate it, was gone. The definition is in the comment now.
- The same for blocking an indicator and removing an app's consent: they were called failed, and undo didn't know about them. Undo also said "failed" when the user had the same consent again already.
- Undo lifted a containment that another incident relied on without saying so. The approval card now names those incidents.
- In a JSON playbook, an empty value in a list, such as `"contains": ["Chief", ""]`, made the condition true for everybody, so a step meant for a few ran for all. It's refused now, by the builder page, `soar check` and the responder. If a client's playbook has one, that playbook stops until it's removed, and the "JSON playbook rejected" alert says so.
- When a run couldn't even plan, for example because storage was down for a minute, nobody was told: Sentinel had its "accepted", and the incident got no comment and no card. A card says so now.
- When Teams didn't take an approval card, usually because its connection had expired, the kit waited the full 30 minutes or 4 hours for an answer nobody could give. It now stops at once and tells the on-call, by email too for a High incident.
- Defender for Office 365 can name a user only as the owner of a mailbox, and the kit ignored that. An alert about forwarding or an inbox rule then had nobody on it, and `respond-inbox-rule` did nothing. The owner counts as the account now, for alerts about what the mailbox does. In a phishing alert the owners are the victims, so there they don't.
- A mail that Defender listed only as a user's submission, and not as a mail message, wasn't seen, so a phishing report could end with "no email actions". It's read now.
- When two incidents about one device wanted the same scan, isolation or evidence at the same moment, Defender refused the second and the kit called it failed, with a card to on-call. It says "already pending" now. Undoing both at once had the same problem.
- `confirm-compromised` recorded a user as its own work when an administrator had already confirmed them, so undo dismissed the administrator's verdict. It leaves them alone now.
- The comment on a pull request didn't say that a change to a library playbook misses a client with its own copy, nor that removing a client's copy puts that client on the library's version at once.
- The account Entra Connect syncs the directory with is protected now. It looks like an ordinary user, and an approved `disable-user` or `force-password-change` on it would have stopped sync for the whole organisation.
- A URL that threat intelligence knows is blocked on every device without an approval, and nothing kept Microsoft's own addresses out of that unless the client had listed them. The kit never blocks the sign-in hosts or Safe Links now, nor Microsoft 365, Azure, GitHub or Google as a whole. One page or one tenant's name there can still be blocked. A card tells people when a block was refused for this, tagged `soar-skipped:shared-service`.
- The hash of an empty file is in some threat feeds. The kit would have blocked it without asking, for every empty file on every device. It's refused now, for quarantine too.
- With two files to quarantine on one device, only the first was checked before asking. Approvers could be asked about one the kit then refused.
- Undo moved every removed mail to the inbox. Now each goes back to where it was: the inbox, Junk or Deleted items, each with a step of its own on the card. When the kit doesn't know, often because Defender had removed the mail already, undo leaves it alone and says so.
- When the answer to removing a mail, or to asking for a new password, got lost, undo didn't list it though it may have been done. It does now, and says it isn't sure.
- When an action couldn't be noted for undo, only the log said so. The incident's comment says it now, so nobody relies on an undo list that misses something.
