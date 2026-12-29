# Tests that need a real tenant

What nobody can find out from the code: how Microsoft's side really answers. Each test says what you need, what to do, what a pass looks like, and what to change when it isn't one. Do them in a **test tenant**, never first at a client.

When you've done one, write the date and the answer in its row, and change what the last column says. The numbers don't change, so an issue or a commit can name one.

## Before you start

Deploy the kit to the test tenant ([dev-testing.md](dev-testing.md)) and keep it in `DryRun` until a test says otherwise. Use test people and test devices only: `soar-test-*` accounts and a machine you can lose.

| You need | For |
|---|---|
| **A.** Azure and Sentinel, tier `none` (with `network.testTenant` set to `true`) | Groups 1 and 2 |
| **B.** The same with tier `standard` (and `strict` for the ones that say so) | Group 3 |
| **C.** Defender for Endpoint Plan 2 with one onboarded test machine, and Defender for Office 365 Plan 2 | Group 4 |
| **D.** Entra ID P2 | Group 5 |

**Asking an API as the kit does.** Some tests ask Microsoft one question with an app-only token and exactly one permission. Use a throwaway app with a certificate, so there's no password to look after:

```sh
az ad sp create-for-rbac --name soar-probe --create-cert          # prints appId, tenant and the certificate's path
# Entra admin center > App registrations > soar-probe > API permissions: add the ONE application permission, grant consent
az login --service-principal -u <appId> --certificate <path.pem> --tenant <tenant> --allow-no-subscriptions
az rest --method get --url "https://graph.microsoft.com/v1.0/..."
az rest --method get --url "https://api.security.microsoft.com/api/..." --resource https://api.securitycenter.microsoft.com
az logout && az ad app delete --id <appId> && rm <path.pem>       # afterwards, signed in as yourself again for the delete
```

A new permission can take a few minutes to work. Wait and try again before you call a 403 a fail.

**Reading what the kit did.** Every action is a row in `SoarAudit_CL`: `SoarAudit_CL | where TimeGenerated > ago(1h) | order by TimeGenerated desc`.

## 1. The way in

| # | Question | Do | Pass | If not |
|---|---|---|---|---|
| T1 | Which product names do automation rules compare? | Raise one alert from each Defender product you have. In Sentinel, look at the runs of the rule for that product (**Automation > the rule > Run history**) and at `SecurityAlert \| distinct ProductName` | The matching `Respond:` rule ran for each | Add the name it shows to `products` in `infra/modules/sentinelAutomationRules.bicep` and to `ProductNames` |
| T2 | Does "alert added" fire when Defender adds an alert, and when it merges two incidents? | Raise two alerts on the same test user an hour apart. Then merge two incidents by hand in the Defender portal | Each time, the playbook runs again and its comment starts "This run is about ..., added after this playbook first ran" | Open the run in the Logic App and compare the trigger's body with T3. If no run started, the rule's condition has to change |
| T3 | Does the payload list every alert, with the fields the kit reads? | From T2, copy the trigger body from the Logic App run. Look at `object.properties.alerts[]` | Every alert is there, with `systemAlertId`, `alertDisplayName` and `productName`. Alerts from Sentinel rules also have `additionalData["Analytic Rule Name"]` | Fix `SentinelIncidentParser.ParseAlerts` and add the body as a fixture (T4) |
| T4 | Do real entities use the property names in the fixtures? | Capture one body each for a user, a device, a phish and an app consent. Replace names, IDs and addresses with the ones the fixtures use | `dotnet run --project tools/replay` against a local host gives a comment with no "Rejected entities" | Fix the property name in `SentinelIncidentParser`. Keep the body in `tests/fixtures/incidents`, **sanitised** |
| T5 | How long until a Defender alert is in `SecurityAlert`? | For 10 alerts: `SecurityAlert \| extend Delay = ingestion_time() - TimeGenerated \| summarize percentiles(Delay, 50, 90)` | 90% within 5 minutes | Runs on part of an incident ask before every action until the row is there. If that's most of them, wait and read again in `AlertEntityScope` |
| T6 | What do the custom details of the 7.9 rule look like? | Consent to a test app with `Mail.Read` as `soar-test-victim`. In the captured body, find `alerts[].properties.additionalData["Custom Details"]` | It's JSON text with `AppId` in it, and the kit's comment names the app | Fix `CustomDetailAppIds` in `SentinelIncidentParser` |
| T7 | Can people run `respond-undo` from the Defender portal? | Let the kit disable `soar-test-victim` (mode `Enforce`, with an approval). On the incident in the Defender portal choose **Run playbook** | `respond-undo` is in the list, and after the approval the account is enabled | Run it from the Azure portal and say so in the runbook |
| T8 | Does the health query work where `SentinelHealth` doesn't exist? | In a workspace that never had health monitoring on, wait for the weekly report, or run `SentinelQueries.Health` by hand | The report says Sentinel has no health data | If it says the health query failed, replace the `union isfuzzy` in that query |
| T43 | Do related and repeated incidents show up? | Raise the same alert for the same test user twice, an hour apart, with `enrichmentComment` on | The second comment names the first incident under related incidents | Check the columns of `SecurityIncident` and `SecurityAlert` that `SentinelQueries.RelatedIncidents` uses. The weekly report uses the same ones |

## 2. Teams and the plumbing

| # | Question | Do | Pass | If not |
|---|---|---|---|---|
| T9 | The approval card's answer, the wait and the post-card path | Answered in the dev tenant: an approval went round and came back ([dev-testing.md](dev-testing.md)) | | |
| T10 | Does Easy Auth accept the Logic App's token? Does `listCallbackUrl` work at `2024-04-01`? | Answered in the dev tenant, on tier `none`. T15 repeats the first one on a private network | | |
| T11 | Do the two alerts on `FunctionAppLogs` see anything? | `FunctionAppLogs \| where FunctionName == "IncidentHttpTrigger"` after a test incident. Then publish a playbook bundle with an unknown action in it | Rows with `AppName` and `FunctionName`, and within an hour the "a JSON playbook was rejected" alert | Correct the column names in `infra/modules/monitoringAlerts.bicep` |
| T12 | Do the pipelines work on GitHub? | In your private deployment repository: open a SOAR change issue, merge its pull request, then run **gitops** and **auto-update** by hand | The playbook is live within minutes, and the plan in the summary is right | The run's log names the step. [gitops.md](gitops.md#what-it-needs-from-github) lists what each needs |
| T13 | What identifies PIM in the audit log, besides a name anybody can use? | Activate one role through PIM, and assign another directly. `AuditLogs \| where OperationName has "member to role" \| project TimeGenerated, OperationName, LoggedByService, InitiatedBy, AdditionalDetails` | One field differs that an app can't set itself: the `servicePrincipalId` under `InitiatedBy.app`, or `LoggedByService` | Leave rule 7.8 as it is. **Don't guess**: a wrong one pages on-call for every activation. When you know, compare that field in `infra/modules/sentinelAnalyticsRules.bicep` instead of `MS-PIM` |

## 3. Private networks

| # | Question | Do | Pass | If not |
|---|---|---|---|---|
| T14 | Does a deployment work with everything private? | Deploy tier `standard` with `deploy-client.yml` from the client's runner, twice | Both runs are green, the publish step included | The failing step tells you which endpoint. Storage: check `snet-private-endpoints` has all eight. SCM: the runner has to resolve the `scm` name to a private address |
| T15 | Do Easy Auth and Durable work with public access off? | Raise a test incident. From outside, `curl -i https://<function>.azurewebsites.net/api/incidents/notify` | The incident gets its comment. From outside it's a 403, or the name doesn't connect | Look at the Function app's log for storage errors, and check the four storage roles in `rbac.bicep` |
| T16 | Does Teams' answer get back in? | On tier `standard`, approve a card with `allowAzureConnectorsTag` set to `false` | The run goes on within a minute | Set it to `true` and try again. If that's what it takes, make it the default |
| T17 | Does the Logic App run on private storage with a share made beforehand? | Stop and start it after T14 | All eleven workflows are listed and enabled | Compare `WEBSITE_CONTENTSHARE` with the share in the storage account |
| T18 | Which hosts does the `strict` firewall still need? | Deploy tier `strict`, raise a test incident, approve a card. `AZFWApplicationRule \| where Action == "Deny" \| summarize count() by Fqdn` | Nothing the kit needs is denied | Add the host to `infra/modules/firewall.bicep`. For one client only, use `network.egressAllowlistAdditions` |
| T19 | Does adding the client's workspace to our private link scope bother anybody else? | Before and after the deployment, from another VNet that uses the same private DNS: run a query on the workspace and send a row to any DCE | Both still work | Set `amplsIncludeSentinelWorkspace` to `false` for that client |
| T20 | Do the policies refuse what they should, and nothing else? | After T14, turn on public access on the Function's storage account by hand | It's refused, with a policy named in the error. A normal redeploy is still green | Correct the definition in `infra/modules/policy.bicep` |

## 4. Defender

| # | Question | Do | Pass | If not |
|---|---|---|---|---|
| T21 | Is `Machine.Read.All` enough to read one device? Learn lists only `Machine.ReadWrite.All` | Probe with `Machine.Read.All`: `GET /api/machines/<id>` | 200 | Change the role in `scripts/SoarPermissionMap.psd1` and tell clients to run `Grant-AppRoles.ps1` again |
| T22 | What does it send for a device with no tags and no group? | The same call for a device that has neither | `machineTags` is there and is an empty list, and `rbacGroupName` is there and is empty or null | Either way, now that you know, make a missing one an error in `DefenderClient.GetMachineAsync`. Until then the kit reads it as "none" |
| T23 | Can the kit recognise its own device action? | In `Enforce`, let it scan the test machine. `GET /api/machineactions?$filter=machineId eq '<id>' and creationDateTimeUtc ge <an hour ago>` | `requestorComment` has the correlation ID from the incident comment in it | Put the ID first in `DeviceActionBase.Comment`, in case it's cut off |
| T24 | Does isolation do what the comments say? | Approve an isolation. Undo it. Then approve one with the machine switched off, undo that too, and switch the machine on | Defender takes the request. A second comment within 15 minutes says confirmed; undo releases it; for the machine that's off, the card says "Not confirmed", and it isn't isolated when it's back | Compare the `status` values in the reply with `MachineActionStatuses` |
| T25 | Which Defender host should an Australian tenant use? | Time `GET /api/machines?$top=1` ten times against `api.security.microsoft.com` and `au.api.security.microsoft.com` | The global host answers, and isn't much slower | Set `Soar__Clients__DefenderBaseUrl`, and add the host to the strict firewall |
| T26 | Do device groups limit an app-only token? | With Unified RBAC on, try to read a device outside the groups given to the app | Write down which it is | If it isn't limited, say so in the threat model |
| T27 | Are the hunting columns filled in? Their names are checked against Microsoft's documentation in `QueryColumnsTests` | Run each query from `HuntingQueries` in Advanced Hunting: sign-ins, message artefacts, copies, clicks, opens, file prevalence. The easiest way to get them is a test phish in `DryRun` with the audit log open | No "couldn't be resolved" errors, and values in `UrlCount`, `AuthenticationDetails`, `IsClickedThrough`, and `SHA256` in `EmailAttachmentInfo` | Fix the column. For sign-ins, set `enrichment.signInTable`. Without `SHA256`, no report with an attachment is closed as clean |
| T28 | Does the phishing flow work from start to finish? | Send a test phish from outside to two test mailboxes, report it from one, click the link in the other. In `Enforce` | Both copies go to the soft-deleted items, the clicker gets an approval card, and undo brings the mail back. After that, `Action` in `EmailPostDeliveryEvents` says inbox for those copies. Repeat it with one copy moved to Junk by Defender: it's listed and removed as well | The comment and `SoarAudit_CL` say which step |
| T29 | Is a report with nothing against it told apart from the rest? | Report an ordinary newsletter, and a message with a link you've added to `ThreatIntelIndicators` | The first is tagged `soar-clean` and stays open, or is closed if `phishing.closeClean` is on. The second isn't tagged. Both incidents have a `MailMessage` or a `SubmissionMail` entity | Look at the notes on the comment: they name what wasn't checked |
| T30 | What's missing with Defender for Office 365 Plan 1? | In a tenant with Plan 1: `EmailEvents \| take 1`, and the same for `EmailUrlInfo`, `EmailAttachmentInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents` | Write down which exist | Set `licences.defenderForOffice365Plan`, and skip that query when it's 1 |

## 5. Entra ID

| # | Question | Do | Pass | If not |
|---|---|---|---|---|
| T44 | Whom do mailbox alerts name? | As a test user, make a rule that forwards to an outside address, and wait for "Creation of forwarding/redirect rule". Look at the incident's entities | An account, or a mailbox with a UPN or object ID: `respond-inbox-rule` finds the user either way | If it has only the primary address, look it up in `SentinelIncidentParser` before using it |
| T31 | Is `GroupMember.Read.All` with `User.Read.All` enough for the group checks? | Probe with those two: `POST /users/<id>/checkMemberGroups` with the approver group's ID | 200, and the ID comes back for a member | Add the role Graph's error names to `Always` in `SoarPermissionMap.psd1` |
| T32 | Does a role show its ID to the kit? | Give a test account Security Reader. As the kit's identity, or a probe with `User.Read.All` and `RoleManagement.Read.Directory`: `GET /users/<id>/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId` | `roleTemplateId` is filled in. Without the second permission it's null, and the kit refuses the action | Use the role from Graph's documentation that fills it in |
| T33 | Can the kit's token confirm a user compromised? | Probe with `IdentityRiskyUser.ReadWrite.All`: `POST /identityProtection/riskyUsers/confirmCompromised` for a test user | 204, and the user's risk is High in the portal | Add the permission the error names |
| T34 | What can and can't it do to administrators? | With `User.EnableDisableAccount.All`, then with `User-PasswordProfile.ReadWrite.All`: `PATCH /users/<id>` for a test user, a Helpdesk Administrator and a Global Administrator, all test accounts | It works for the user. Write down what happens for the other two | The kit refuses protected roles before it asks. If Graph allows more than expected, say so in the threat model |
| T35 | Does "change password at next sign-in" work with an app-only token? | As T34, with `passwordProfile.forceChangePasswordNextSignIn` only. Sign in as the user | Asked for a new password, and the old one still works until then | Leave `forcePasswordChangeWithoutRiskPolicy` off and use the risk policy |
| T36 | Can it read a mail folder's name? | Make a rule in a test mailbox that moves mail about invoices to RSS Feeds. Probe with `MailboxSettings.ReadWrite` only: `GET /users/<id>/mailFolders/<folder id>` | 200 with `displayName` | Add `Mail.ReadBasic.All` to `inboxRules` in the map. Until then such a rule is called suspicious because its folder can't be named, or its mailbox as not read |
| T37 | Can `MailboxSettings.ReadWrite` be limited to user mailboxes? | Follow Microsoft's guide to RBAC for Applications in Exchange Online, with a scope that leaves out one test mailbox | The kit reads the rules of the others, and names that one as not read | Accept the risk (R9 in the threat model) |

## Later, if somebody wants the feature

These don't hold anything up. Each is a question about something the kit doesn't do yet.

| # | Question | Try |
|---|---|---|
| T38 | Can automated investigations' pending actions be read and approved by API? | Look for them in Graph's `security` API with an incident that has one pending |
| T39 | Can incidents be merged by API? | Try it on two test incidents with `security/incidents` in Graph |
| T40 | Can a managed identity block a sender? | `Connect-ExchangeOnline -ManagedIdentity` on a Flex Consumption app, and Graph beta's `tenantAllowOrBlockListAction` |
| T41 | Is Graph `security/incidents` better than the Sentinel API for comments? | Write a comment with each on a Defender incident, and see which shows in the Defender portal |
| T42 | What are the detections for repeated MFA prompts called? | Deny ten prompts as a test user, then `SecurityAlert \| distinct AlertName`. Compare with the trigger of `playbooks/mfa-fatigue.json` |
