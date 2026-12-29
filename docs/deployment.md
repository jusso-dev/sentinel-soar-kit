# Deployment and onboarding

How one client goes from nothing to a running kit. Follows DESIGN.md sections 13, 17 and 18. The core deployment path has been exercised in a dev tenant (tier `none`, no Defender or Entra P2 licences; see [dev-testing.md](dev-testing.md)). Private VNet tiers (`standard`/`strict`) and Defender/P2-licensed actions remain to verify against a live tenant; items marked *to verify* are listed at the end.

## What runs where

| Who | Where | What |
|---|---|---|
| Client admin, through PIM | Their workstation | One-off scripts that need Entra or subscription admin rights |
| `gh-deploy-<client>` | The client's self-hosted runner inside the SOAR VNet | Every deployment (`deploy-client.yml`) |
| CI | `vars.CI_RUNNER`: the dedicated CI runner's label (`soar-ci`), default `ubuntu-latest`. Never `self-hosted` or a client label. | Build, tests, lint. No Azure access. |
| Release | Same as CI, plus the `dev` runner when `DEV_ENABLED=true` | Builds release assets |

No AWS CodeBuild or CodePipeline, anywhere.

## Your deployment repository

Clients are deployed from a private repository of your own, not from the public kit. It holds the kit plus your `clients/` folders, and it builds its own releases: `deploy-client.yml` and `auto-update.yml` look for releases and tags in the repository they run in. Set it up once, starting at the release you want:

```sh
git clone https://github.com/jusso-dev/sentinel-soar-kit soar && cd soar
git remote rename origin upstream
git checkout -B main v1.2.0                       # the release you start on
gh repo create <org>/<name> --private
git remote add origin https://github.com/<org>/<name>.git
git push -u origin main
git push origin v1.2.0                            # release.yml builds your copy of the release
```

To bring in a newer release of the kit:

```sh
git fetch upstream --tags
git merge v1.3.0
git push origin main
git push origin v1.3.0
```

Then move each client to it, by hand with `scripts/Set-ClientRelease.ps1` or through the [automatic update pull requests](gitops.md#automatic-updates).

- **The release's commit must be on your `main`.** If `main` is protected and the update goes through a pull request, merge it with a merge commit. After a squash or rebase merge `release.yml` stops with "Tag isn't on main".
- **Push the tag after `main`, and no more than three tags at a time.** GitHub [starts no workflow](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#push) when more are pushed at once.
- **Leave the kit's code and dependencies as they are.** Client differences belong in `clients/`. Close Dependabot's pull requests there: the kit's releases bring those updates, and merging them yourself causes conflicts later.
- If GitHub refuses a push because it changes workflow files, give your login that right with `gh auth refresh -s workflow`.

## 1. One-off onboarding (client admin)

Run in this order. Every script supports `-WhatIf`; run with it first.

```powershell
# Graph sign-in for the admin (delegated). The scripts call Invoke-MgGraphRequest.
Connect-MgGraph -TenantId <tenant> -Scopes Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, Group.ReadWrite.All, GroupMember.ReadWrite.All, User.Read.All

# a. Groups: SOAR-Protected-Identities and SOAR-Approvers. Put the IDs into soar.config.json.
./scripts/New-ProtectedGroups.ps1 -TenantId <tenant> -ProtectedMembers breakglass01@<domain> -ApproverMembers soc1@<domain>

# b. Responder app registration with the Responder.Invoke app role. Put the client ID and URI into
#    soar.config.json under "deployment".
./scripts/New-ResponderAppRegistration.ps1 -Client <client> -TenantId <tenant>
```

```sh
# c. Set-only Key Vault role for the deploy identity (subscription scope, needs roleDefinitions/write).
az deployment sub create -l australiaeast -f infra/onboarding/secretWriterRole.bicep -p soarResourceGroupName=rg-soar-prod
# Put the output roleDefinitionId into soar.config.json as deployment.deployVaultWriterRoleId.
```

Also by hand (the checklist in `clients/<client>/ONBOARDING.md`): the Lighthouse offer (`infra/lighthouse/delegation.bicep`), the `gh-deploy-<client>` app registration with a GitHub OIDC federated credential, the resource group, the Teams service account, attack disruption exclusions for break-glass accounts, and GitHub environments `<client>-pilot` and `<client>-prod`, each with variables `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_CLIENT_ID` and `RESOURCE_GROUP` and required reviewers. No secrets. Not every GitHub plan has these for a private repository: check [what it needs from GitHub](gitops.md#what-it-needs-from-github) first.

Give each environment a deployment branch rule that allows `main` only (Settings > Environments > Deployment branches and tags; the `dev` environment also needs the `v*.*.*` tag pattern for `release.yml`). `deploy-client.yml` takes `infra/`, `scripts/`, `schemas/` and `tests/fixtures/` from the release tag, but `clients/` and the workflow file itself come from the dispatched ref, so without the rule anyone who can push a branch could deploy their own client config or pipeline changes.

**After the first deployment, you don't have to deploy by hand.** [gitops.md](gitops.md) sets up deployments on merge, automatic updates and playbook publishing.

## 2. Client folder

`clients/_template/` is the starter template for a client. Copy it into your private deployment repository (in the public kit repo, `clients/dev/` is git-ignored so local dev-tenant IDs never get committed):

```sh
cp -r clients/_template clients/<client>
```

**Every client value lives in one file: `clients/<client>/soar.config.json`.** The `params.*.bicepparam` files read it and never need editing. Fill in the file, then run the check, which lists every template value you haven't replaced yet:

```sh
pwsh scripts/Test-ClientConfig.ps1 -Client <client>
#   FAIL  clients/acme/soar.config.json
#         4 template value(s) still to fill in:
#           tenantId = '00000000-0000-0000-0000-000000000000' (the all-zero GUID)
#           deployment.teamsChannelId = '19:REPLACE-ME@thread.tacv2' (a REPLACE marker)
#           ...
```

CI and the deploy job run the same check, so a config with a leftover placeholder (the all-zero GUID, `REPLACE`, `contoso` or `example.com`) or a secret-shaped value (JWT, SAS signature, storage key, private key, Entra client secret or GitHub token) fails before it can merge or deploy, without printing the value.

| Key in `soar.config.json` | Where it comes from |
|---|---|
| `client` | The folder name |
| `tenantId` | The client's Entra tenant ID |
| `mode` | Leave as `DryRun` |
| `protectedIdentities.groupId`, `approvals.approverGroupId` | `New-ProtectedGroups.ps1` output (section 1a) |
| `protectedIdentities.upnPatterns`, `protectedDevices`, `allowlist` | The answers in `clients/<client>/ONBOARDING.md`. A domain in `allowlist.domains` is never blocked, nor any page on it. Think about the client's own SharePoint and OneDrive (`acme.sharepoint.com`, `acme-my.sharepoint.com`): listed, one entry in threat intelligence can't take them from everybody, but a malicious file there has to be removed by hand |
| `deployment.location` | The Sentinel workspace's region (optional; default `australiaeast`) |
| `deployment.sentinelWorkspaceResourceId` | Workspace > Properties > Resource ID |
| `deployment.responderAppClientId`, `deployment.responderAppIdUri` | `New-ResponderAppRegistration.ps1` output (section 1b). Leave the URI empty for `api://soar-responder-<client>` |
| `deployment.teamsTeamId`, `deployment.teamsChannelId`, `deployment.priorityChannelId` | Teams > channel > Get link to channel (`groupId=` and the `19:...@thread.tacv2` part) |
| `deployment.breakGlassAccounts` | The client's break-glass UPNs or Entra object IDs |
| `deployment.onCallOwnerObjectId` | Optional. Object ID of the on-call owner for High incidents |
| `deployment.deployPrincipalObjectId` | Object ID of the `gh-deploy-<client>` service principal |
| `deployment.deployVaultWriterRoleId` | `secretWriterRole.bicep` output (section 1c) |
| `deployment.sentinelAutomationPrincipalObjectId` | Optional. Object ID of the "Azure Security Insights" service principal |
| `deployment.incidentsHandledBy` | Only with both a pilot and a prod environment: which one Sentinel sends incidents to (see below) |
| `onCall.emailTo` | Optional. Also email every priority card here: a break-glass sign-in, a privileged role assigned outside PIM, a protected account or device, or a High incident nobody decided on or that wasn't fully handled. The email goes out even when Teams is down, so set it |
| `deployment.alertEmailAddresses` | MSP on-call addresses. They're emailed when the kit itself fails. `[]` is allowed, and means nobody is |
| `network.tier`, `network.addressSpace` | `standard` (/24) or `strict` (/23). `none` has public endpoints: it's for a test tenant, and is refused unless `network.testTenant` is `true` |
| `noiseReduction.knownBenign` | Delete the example rule or give it a real owner |

`deployment` is deploy-time only: `ConvertTo-AppSettings.ps1` leaves it out of the Function app's settings. Like the rest of the file it holds IDs, never secrets.

Also in the folder: `ONBOARDING.md`, the questions to ask the client and a checklist to work through, and `release.json`, the release each environment runs and how it gets updates ([gitops.md](gitops.md#automatic-updates)). Leave its versions empty until the first deployment works. `playbooks` in `soar.config.json` lists the client's JSON playbooks ([playbooks.md](playbooks.md)). Check the Bicep side locally with `az bicep build-params --file clients/<client>/params.prod.bicepparam`.

A release tag made before this change has a schema without `deployment`, so deploy a release that includes it.

The strict tier needs a /23 address space; standard fits in a /24.

### Pilot and prod side by side

You don't need two environments to try the kit out: `mode` and the pilot group (section 6) do that. A pilot environment is for trying a **new release** of the kit before production gets it. Both read the client's one Sentinel workspace, so:

- **Each has its own resource group**, for example `rg-soar-pilot` and `rg-soar-prod`. The deployment refuses to put one in the other's: their policies would block each other and their private DNS records would clash. For the same reason they can't both use central private DNS zones.
- **One of them handles incidents**, named in `deployment.incidentsHandledBy`. The other is deployed and smoke-tested, but Sentinel sends it nothing. If both had the rules, every incident would be handled twice. Without the setting the deployment stops rather than take over the other one's incidents.
- To prove a release on real incidents first, set it to `pilot` for a while, then back to `prod`. Each change is a pull request and a deployment.

## 3. Runner

The first deployment has to create the runner VM it will later run on. Bootstrap **once, in an empty resource group**, from an admin workstation with a registration token (it lasts an hour and is never stored) and an SSH public key:

```sh
az deployment group create -g rg-soar-prod -f infra/main.bicep \
  -p clients/<client>/params.prod.bicepparam \
  -p deployRunner=true deployAutomationRules=false \
     runnerSshPublicKey="$(cat ~/.ssh/id_ed25519.pub)" runnerRegistrationToken=<token from GitHub> \
     runnerRepoUrl=https://github.com/<you>/<your private deployment repo>
```

**Never run that command again on a live environment.** It has no `soarAppSettings`, so it would reset the app to defaults: `DryRun`, and no protected or approver groups. To replace a runner, delete the VM and deploy the runner on its own. The `soar-rg-cannot-delete` lock on the resource group blocks the delete, so remove it first (through PIM; the alert about a removed lock will fire) and run `deploy-client.yml` afterwards to put it back:

```sh
az deployment group create -g rg-soar-prod -n runner -f infra/modules/runner.bicep \
  -p location=<region> name=vm-soar-runner-<client> \
     subnetId=$(az network vnet subnet show -g rg-soar-prod --vnet-name vnet-soar-<client> -n snet-runner --query id -o tsv) \
     labels=soar-deploy,<client>,prod killSwitchLabels=soar-killswitch,<client>,prod \
     adminSshPublicKey="$(cat ~/.ssh/id_ed25519.pub)" registrationToken=<token from GitHub> \
     repoUrl=https://github.com/<you>/<your private deployment repo>
```

For pilot, add `-pilot` to the VM and VNet names and use `pilot` in both label lists.

The VM registers two runners, both with `--no-default-labels`, so neither picks up CI jobs:

| Labels | Runs |
|---|---|
| `soar-deploy,<client>,<environment>` | Deployments and playbook changes |
| `soar-killswitch,<client>,<environment>` | Only the kill switch, so the button never waits for a deployment to finish |

Before relying on them, check that both show as **Idle** under Settings > Actions > Runners. A runner registered before this change has neither the environment label nor a kill switch runner: replace it as above.

## 4. Deploy (`deploy-client.yml`)

Started by `gitops.yml` when something changes, or by hand with `client`, `environment` and `version` (empty means the one in `release.json`). It stops if the kill switch is on, or is pressed before the last Bicep pass ends ([runbook.md](runbook.md#kill-switch)). The job:

1. Validates the client's config, downloads the release assets and checks their SHA256 sums.
2. Signs in with GitHub OIDC.
3. Flattens `soar.config.json` into `Soar__*` app settings (`scripts/ConvertTo-AppSettings.ps1`, which refuses anything that looks like a secret).
4. **Pass 1:** deploys `main.json` with the compiled bicepparam, `soarAppSettings`, `gitSha` and `deployAutomationRules=false`. `seedWorkflowUrlSecrets` is `true` only when neither workflow URL secret exists yet (a new environment), so a redeploy doesn't reset the real callback URLs to the placeholder. If the job can't tell, it stops before changing anything. On a brand-new Logic App, pass 1 can fail with `ResourceNotFound` reading the app's system identity; the job retries once after 60 seconds.
5. Publishes the Function package with the Flex Consumption publish API (`/api/publish?type=zip` on the SCM host) and zip-deploys the Logic App workflows.
6. **Pass 2:** the same deployment with `deployAutomationRules=true` (and `seedWorkflowUrlSecrets=false`). Sentinel checks that a rule's playbook exists, so rules go on only after the workflows are loaded. The job warns if the `teams` or `office365` connection isn't authorised yet (see below).
7. Reads the `approval` and `post-card` workflow callback URLs and writes them to Key Vault (`approval-workflow-url`, `post-card-workflow-url`), masked. Then it refreshes the Function app's Key Vault references (`config/configreferences/appsettings/refresh`), restarts the app and fails unless both references report `Resolved`. A restart alone left the reference on the old value in the dev tenant.
8. Publishes the client's JSON playbooks (`Publish-Playbooks.ps1`), built by the `soar` tool from the release. On a first deployment this waits up to 5 minutes for the deploy identity's new role on the container.
9. Runs `Test-AppRoles.ps1` and fails on drift.
10. Smoke test: rewrites a sanitised fixture's incident ARM ID to this client's Sentinel workspace (so `AllowedWorkspaceResourceId` accepts it), makes it Informational so that no Teams card goes out, and posts it to `/api/incidents/notify` from inside the VNet. It only runs while the client is in `DryRun` or `Off`.

`az deployment group create` can't take a `.bicepparam` together with `main.json`, so the job compiles the bicepparam to JSON first (`az bicep build-params`) and adds the overrides after it.

**Teams and Office 365 authorisation and the first deployment.** The `teams` and `office365` API connections are created unauthorised, and only a person can authorise them (section 5, after the first deployment). Pass 2 turns the automation rules on in the same run, so between the end of the first deployment and that authorisation, incidents still get enrichment, tags and audit rows but **no Teams cards, approval cards or emails**: the post-card and approval runs fail and the Logic App run-failure alert fires. The pipeline can't authorise the connections, so it warns instead. A new client is in `DryRun`, so nothing is missed that would have acted, but authorise the connections straight after the first deployment, before anyone relies on the cards.

## 5. Grant API permissions (client admin, through PIM)

Once the first deployment has created the identities:

```powershell
./scripts/Grant-AppRoles.ps1 -ConfigPath clients/<client>/soar.config.json `
  -ResponderPrincipalId <responderIdentityPrincipalId output> `
  -LogicAppPrincipalId <logicAppPrincipalId output> `
  -ResponderAppClientId <responder app client ID> `
  -DeployPrincipalId <gh-deploy-<client> object ID> -WhatIf
```

It grants only what the enabled quick wins need (`scripts/SoarPermissionMap.psd1`), plus `Responder.Invoke` for the Logic App identity. It never removes roles. `-DeployPrincipalId` gives the deploy identity Graph `Application.Read.All` so the pipeline's drift check can run. `-DeploySmokeTest` also gives it `Responder.Invoke` for the smoke test. The deployment lets that identity through Easy Auth by itself, as long as `deployment.deployPrincipalObjectId` is filled in. To do without the smoke test and keep that identity out, set the variable `SMOKE_TEST` to `false` on the GitHub environment.

Then authorise the `teams` and `office365` API connections once, in the portal, as the Teams service account (API connection > Edit API connection > Authorize). Do it straight after the first deployment: the automation rules are already on, and until then no cards or emails go out (see section 4). Re-run `deploy-client.yml`, or check each connection's status shows `Connected`, to confirm.

### Every permission and why it is needed

#### Microsoft Graph and Defender for Endpoint app roles (`id-soar-responder`)

Single source of truth: `scripts/SoarPermissionMap.psd1`. `Grant-AppRoles.ps1` grants only what the client's enabled quick wins, JSON playbooks, and `licences` need, and `Test-AppRoles.ps1` fails the deployment on drift. When `licences.defenderForEndpointPlan` is `0`, all `WindowsDefenderATP` roles are omitted (and the responder skips device enrichment, device actions, and Defender indicator blocking). When `licences.entraIdP2` is `false`, Identity Protection roles (`IdentityRiskyUser.*`, `IdentityRiskEvent.Read.All`) are omitted (and the responder skips risk lookups and `confirm-compromised`).

| Quick win | Graph | WindowsDefenderATP |
|---|---|---|
| always | User.Read.All, GroupMember.Read.All, RoleManagement.Read.Directory, ThreatHunting.Read.All | Ti.ReadWrite.All |
| phishing | SecurityAnalyzedMessage.ReadWrite.All, User.RevokeSessions.All, IdentityRiskyUser.ReadWrite.All (+ User-PasswordProfile.ReadWrite.All if `phishing.forcePasswordChangeWithoutRiskPolicy`) | |
| riskySignIn | User.RevokeSessions.All, User.EnableDisableAccount.All, IdentityRiskyUser.ReadWrite.All, IdentityRiskEvent.Read.All | |
| deviceMalware | | Machine.Read.All, Machine.Scan, Machine.CollectForensics, Machine.Isolate, Machine.RestrictExecution, Ti.ReadWrite.All |
| inboxRules | MailboxSettings.ReadWrite | |
| riskyOAuthConsent | DelegatedPermissionGrant.ReadWrite.All, Application.Read.All, User.RevokeSessions.All | |
| enrichmentComment | IdentityRiskyUser.Read.All (not needed if ReadWrite is granted), IdentityRiskEvent.Read.All | Machine.Read.All |
| severityNotify, breakGlassPage, privilegedRoleOutsidePim, noiseReduction, weeklyReport | none | none |

JSON playbooks add what their own actions and facts need, whatever the quick wins say. `quarantine-file` is the only action with a permission no quick win uses: WindowsDefenderATP `Machine.StopAndQuarantine`. `Get-PermissionMap.ps1 -ConfigPath <file>` lists a client's permissions with the reason for each.

| Resource | Permission | Why it is needed |
|---|---|---|
| Microsoft Graph | `User.Read.All` | Read user profile (`id`, UPN, `accountEnabled`, `displayName`) for protected-identity guard, enrichment, and approval card names (`GET /users/{id}`) |
| Microsoft Graph | `GroupMember.Read.All` | Check transitive membership in `SOAR-Protected-Identities`, `SOAR-Approvers`, and pilot groups (`POST /users/{id}/checkMemberGroups`, `getMemberGroups`) |
| Microsoft Graph | `RoleManagement.Read.Directory` | Read active directory role template IDs and PIM role eligibility schedules so administrators are always protected (`transitiveMemberOf`, `roleEligibilitySchedules`) |
| Microsoft Graph | `ThreatHunting.Read.All` | Run Advanced Hunting KQL for phishing copies/artefacts/clicks/attachment opens, sign-ins, and file prevalence (`POST /security/runHuntingQuery`) |
| Microsoft Graph | `SecurityAnalyzedMessage.ReadWrite.All` | Soft-delete malicious emails and move them back on undo (`POST /security/collaboration/analyzedEmails/remediate`) |
| Microsoft Graph | `User.RevokeSessions.All` | Invalidate refresh tokens after phishing click, risky sign-in, or OAuth compromise (`POST /users/{id}/revokeSignInSessions`) |
| Microsoft Graph | `User.EnableDisableAccount.All` | Disable an account on approval and re-enable it on undo (`PATCH /users/{id}`) |
| Microsoft Graph | `User-PasswordProfile.ReadWrite.All` | Optional (`phishing.forcePasswordChangeWithoutRiskPolicy: true`): require password reset at next sign-in (`PATCH /users/{id}`) |
| Microsoft Graph | `IdentityRiskyUser.Read.All` / `ReadWrite.All` | Read user risk for enrichment (`Read.All`), or confirm compromised and dismiss on undo (`ReadWrite.All`; supersedes `Read.All`) |
| Microsoft Graph | `IdentityRiskEvent.Read.All` | List Identity Protection risk detections from the last 30 days on incident comments and approval cards (`GET /identityProtection/riskDetections`) |
| Microsoft Graph | `MailboxSettings.Read` / `ReadWrite` | Inspect suspicious inbox forwarding/hiding rules (`Read`), or delete them on approval (`ReadWrite`; supersedes `Read`) |
| Microsoft Graph | `DelegatedPermissionGrant.ReadWrite.All` | List and delete risky OAuth delegated permission grants, and recreate them on undo (`oauth2PermissionGrants`) |
| Microsoft Graph | `Application.Read.All` | Read OAuth app name, publisher, and permissions for consent cards (`servicePrincipals`). Also granted to `gh-deploy-<client>` so `Test-AppRoles.ps1` can audit responder grants |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Look up, submit, and delete Defender custom threat indicators (`GET/POST/DELETE /api/indicators`) |
| WindowsDefenderATP | `Machine.Read.All` | Read device DNS name, tags, RBAC group, risk score, and IP addresses for the protected-device guard, VPN check, and enrichment (`GET /api/machines/{id}`) |
| WindowsDefenderATP | `Machine.Scan` | Start quick antivirus scans (`POST /api/machines/{id}/runAntiVirusScan`) |
| WindowsDefenderATP | `Machine.CollectForensics` | Collect Defender investigation packages (`POST /api/machines/{id}/collectInvestigationPackage`) |
| WindowsDefenderATP | `Machine.Isolate` | Isolate a device on approval, release it on undo, and cancel pending isolations (`isolate`, `unisolate`, `machineactions/{id}/cancel`) |
| WindowsDefenderATP | `Machine.RestrictExecution` | Restrict unsigned app execution and lift restriction on undo (`restrictCodeExecution`, `unrestrictCodeExecution`) |
| WindowsDefenderATP | `Machine.StopAndQuarantine` | Only when a JSON playbook uses `quarantine-file`: stop and quarantine a file by SHA-1 (`StopAndQuarantineFile`) |
| `soar-responder-<client>` | `Responder.Invoke` | Granted to the Logic App identity (and optionally `gh-deploy-<client>` for the smoke test) so Easy Auth and `CallerAuthorizer` accept its calls |

#### Azure RBAC roles (assigned by Bicep)

| Identity | Role | Scope | Why it is needed |
|---|---|---|---|
| `id-soar-responder` | Storage Blob Data Owner | Function storage account (`stsoarfn`) | Identity-based `AzureWebJobsStorage`, Durable task hub, Flex package reads, playbook bundle reads (shared key is off) |
| `id-soar-responder` | Storage Queue Data Contributor | Function storage account | Durable Functions orchestration and work-item queues |
| `id-soar-responder` | Storage Table Data Contributor | Function storage account | Durable history/instances, `SoarIdempotency`, undo history, and alert/asked leases |
| `id-soar-responder` | Key Vault Secrets User | SOAR Key Vault (`kv-soar`) | Resolve Key Vault references for `approval-workflow-url` and `post-card-workflow-url` |
| `id-soar-responder` | Monitoring Metrics Publisher | Application Insights & audit DCR | Entra-authenticated telemetry (local auth off) and Logs Ingestion writes to `SoarAudit_CL` |
| `id-soar-responder` | Microsoft Sentinel Responder | Client Sentinel workspace | Write incident comments, add `soar-*` labels, add tasks, assign, change severity, and close incidents |
| `id-soar-responder` | Log Analytics Reader | Client Sentinel workspace | Query `ThreatIntelIndicators`, `SecurityIncident`, `SecurityAlert`, `SoarAudit_CL`, and `SentinelHealth` |
| Logic App system identity (`la-soar-*`) | Microsoft Sentinel Responder | Client Sentinel workspace | Authenticate the managed-identity Sentinel incident trigger connector |
| Logic App system identity (`la-soar-*`) | Monitoring Metrics Publisher | Application Insights | Entra-authenticated Logic App telemetry |
| `gh-deploy-<client>` | `SOAR Key Vault Secret Writer` (custom) | SOAR Key Vault | Set `approval-workflow-url` and `post-card-workflow-url` after zip deploy without permission to read any secret |
| `gh-deploy-<client>` | Storage Blob Data Contributor | `soar-content` container only | Publish `playbooks.json` via `Publish-Playbooks.ps1` without access to Durable state or the Function package |
| Azure Security Insights SP | Microsoft Sentinel Automation Contributor | SOAR resource group | Allow Sentinel automation rules to invoke the Logic App trigger workflows |

#### One-off client admin rights and GitHub workflow permissions

- **Client admin onboarding (delegated, through PIM):** Graph `Application.ReadWrite.All` (create `soar-responder-<client>`), `AppRoleAssignment.ReadWrite.All` (grant API app roles), `Group.ReadWrite.All` and `GroupMember.ReadWrite.All` (create and populate `SOAR-Protected-Identities` and `SOAR-Approvers`), `User.Read.All` (resolve member UPNs); plus Azure `Microsoft.Authorization/roleDefinitions/write` once on the subscription for `infra/onboarding/secretWriterRole.bicep`.
- **GitHub Actions workflows:** Every job declares minimal `permissions:`. CI and release packaging use `contents: read`; release publishing uses `contents: write`; `review.yml` runs branch code with `contents: read` and posts comments in a separate job with `pull-requests: write`; `deploy-client.yml` and `sync-playbooks.yml` use `id-token: write` (Azure OIDC, no stored secrets), `contents: read`, and `deployments: read` (to prevent older commits from replacing newer deployments); `kill-switch.yml` uses `id-token: write` and `contents: read`; `auto-update.yml` uses `contents: write`, `pull-requests: write`, `deployments: read`, and `actions: write`, and `change-request.yml` uses `contents: write`, `issues: write`, `pull-requests: write`, and `actions: write` (both only when `GITOPS_ENABLED=true`).

## Settings reference

Every client-specific value is validated by `schemas/soar.config.schema.json` (or `schemas/release.schema.json`) and `scripts/Test-ClientConfig.ps1`. Missing optional keys use the code defaults below (`src/Soar.Core/Options/SoarOptions.cs`).

### `clients/<client>/soar.config.json`

| Setting | Default / required | Why it exists |
|---|---|---|
| `client` | Required (`^[a-z0-9][a-z0-9-]{1,30}$`) | Short name matching the folder; names Azure resources and runner labels |
| `tenantId` | Required (GUID) | Client's Entra tenant ID; Easy Auth and `CallerAuthorizer` reject any other tenant |
| `mode` | Required (`DryRun` on new clients) | Global kill switch: `Off`, `DryRun`, `ApprovalOnly`, or `Enforce` |
| `actions.<Key>.enabled` | `true` (all 19 keys) | Per-action kill switch (`IsolateDevice`, `DisableUser`, etc.) without changing global `mode` |
| `protectedIdentities.groupId` | Required (GUID) | `SOAR-Protected-Identities` group object ID; user actions fail closed if missing |
| `protectedIdentities.roleTemplateIds` | 12 privileged built-in roles (+ 2 sync roles) | Extra Entra role template IDs to protect; added to defaults, never replaces them |
| `protectedIdentities.upnPatterns` | `[]` | Case-insensitive UPN globs (e.g. `breakglass*@*`, `*-admin@*`) checked before any lookup |
| `protectedDevices.tags` | `["soar-no-isolate"]` | Defender machine tags that refuse all device actions |
| `protectedDevices.deviceGroups` | `[]` | Defender RBAC device group names (e.g. `Domain Controllers`) that refuse all device actions |
| `protectedDevices.devices` | `[]` | Explicit Defender machine IDs or DNS hostnames that refuse all device actions |
| `allowlist.domains` | `[]` | Domains (and their subdomains) never blocked as indicators |
| `allowlist.ipRanges` | `[]` | IP addresses or CIDR ranges never blocked as indicators |
| `allowlist.fileHashes` | `[]` | MD5, SHA-1, or SHA-256 hashes never blocked as indicators |
| `approvals.approverGroupId` | Required (GUID) | `SOAR-Approvers` object ID; responder checks membership live and refuses self-approval |
| `approvals.highSeverityTimeout` | `00:30:00` | Maximum wait for approval on High incidents before timing out with no action |
| `approvals.defaultTimeout` | `04:00:00` | Maximum wait for approval on non-High incidents |
| `fanOut.maxUsers` | `5` (1–100) | Beyond this many users on one incident, all user actions require approval |
| `fanOut.maxDevices` | `10` (1–100) | Beyond this many devices on one incident, all device actions require approval |
| `fanOut.maxIndicators` | `20` (1–500) | Beyond this many indicators on one incident, all indicator blocks require approval |
| `indicators.expiryDays` | `30` (1–365) | Automatic expiry for Defender custom indicators created by the kit |
| `callers.allowedAppIds` | Set by Bicep (Logic App + optional smoke test) | Extra client IDs allowed to call the responder HTTP triggers |
| `callers.requiredRole` | `Responder.Invoke` | App role required in the caller's token |
| `quickWins.<name>` | `true` for all 11 quick wins | Switches each built-in quick win (`phishing`, `enrichmentComment`, `severityNotify`, `deviceMalware`, `riskySignIn`, `inboxRules`, `breakGlassPage`, `privilegedRoleOutsidePim`, `riskyOAuthConsent`, `noiseReduction`, `weeklyReport`), its rules, and its API roles |
| `playbooks.<id>` | `{}` (none enabled) | Enables a JSON playbook in `Off`, `DryRun`, `ApprovalOnly`, or `Enforce` (capped by global `mode`) |
| `licences.defenderForOffice365Plan` | `2` (`0`, `1`, `2`) | Controls Defender for Office 365 phishing hunting and remediation steps |
| `licences.defenderForEndpointPlan` | `2` (`0`, `1`, `2`) | Controls Defender for Endpoint device enrichment, device actions, Defender indicator blocking, and `WindowsDefenderATP` API roles (`0` omits all `WindowsDefenderATP` roles) |
| `licences.entraIdP2` | `true` | Enables Identity Protection risk lookups, `confirm-compromised`, and Identity Protection Graph roles (`false` omits `IdentityRiskyUser.*` and `IdentityRiskEvent.Read.All`) |
| `licences.defenderForCloudApps` | `true` | Reserved licence record for onboarding tracking |
| `licences.workloadIdPremium` | `false` | Reserved licence record for Conditional Access on `gh-deploy-<client>` |
| `businessHours.timeZone` | `UTC` | IANA (`Australia/Sydney`) or Windows (`AUS Eastern Standard Time`) time zone for Medium incident notifications |
| `businessHours.start` / `end` | `08:00` / `18:00` | Local window when Medium incidents post a Teams card |
| `businessHours.days` | Mon–Fri | Working days for Medium incident notifications |
| `noiseReduction.duplicateWindow` | `1.00:00:00` | Window to tag incidents with the same alerts and a shared entity as `soar-duplicate` |
| `noiseReduction.defaultDryRunPeriod` | `14.00:00:00` | Mandatory DryRun period after `addedOn` before a new known-benign rule can auto-close |
| `noiseReduction.knownBenign[]` | `[]` (max 100) | Named rules (`name`, `alertNamePattern`, `owner`, `addedOn`, `reviewBy`, optional `dryRunUntil`) that close known noise; stop closing after `reviewBy` |
| `phishing.copySearchWindow` | `7.00:00:00` | How far back Advanced Hunting searches for copies of a malicious email |
| `phishing.maxCopies` | `200` (1–1000) | Cap on automatic email soft-deletes before approval is required |
| `phishing.forcePasswordChangeWithoutRiskPolicy` | `false` | Plans `force-password-change` for phish clickers when risk-based CA isn't deployed (requires `User-PasswordProfile.ReadWrite.All`) |
| `phishing.closeClean` | `false` | When `false`, clean-looking user reports stay open tagged `soar-clean` for human review; set `true` only if the client accepts auto-closing unseen lookalike phish |
| `enrichment.signInTable` | `EntraIdSignInEvents` | Advanced Hunting sign-in table (`EntraIdSignInEvents` or `AADSignInEventsBeta`) |
| `enrichment.signInLookback` | `7.00:00:00` | Lookback for sign-in enrichment queries |
| `enrichment.relatedIncidentLookback` | `7.00:00:00` | Lookback for related Sentinel incidents |
| `enrichment.maxEntities` | `10` (1–50) | Maximum users and devices enriched per incident |
| `enrichment.vpnRanges` | `[]` | Full-tunnel VPN CIDR ranges; adds a warning on device isolation cards when a device IP matches |
| `onCall.emailTo` | `[]` | Addresses emailed for every priority card (break-glass, protected target, non-PIM role, High failure/undecided), even when Teams is down |
| `report.schedule` | `0 0 22 * * 0` | 6-field UTC NCRONTAB for the weekly operations report (Flex Consumption runs in UTC) |
| `report.emailTo` | `[]` | Addresses emailed a copy of the weekly operations report |
| `pilot.userGroupId` / `deviceTag` | unset (act on everyone) | Restricts live actions to listed pilot users/devices; everyone else stays in DryRun |
| `network.tier` | Required (`standard`, `strict`, `none`) | Private VNet + NAT (`standard`), VNet + Azure Firewall allowlist (`strict`), or public test-only (`none`) |
| `network.testTenant` | `false` | Must be `true` to allow `network.tier: none` |
| `network.addressSpace` | Required (CIDR) | SOAR VNet CIDR (`/24` minimum for `standard`, `/23` minimum for `strict`) |
| `network.centralPrivateDnsResourceGroupId` | `""` | Optional resource group of existing central private DNS zones |
| `network.egressAllowlistAdditions` | `[]` | Optional extra FQDNs allowed through the `strict` Azure Firewall |
| `deployment.*` | Deploy-time only (see section 2 table) | Passed to Bicep via `params.<env>.bicepparam`; excluded from Function app settings |

### `clients/<client>/release.json`

| Setting | Default / required | Why it exists |
|---|---|---|
| `updates.automatic` | Required (`boolean`) | Enables nightly update PRs from `auto-update.yml` |
| `updates.allow` | `minor` (`patch`, `minor`, `major`) | Largest version step automatic updates may propose |
| `updates.waitDays` | `3` (0–90) | Days a release must be published before proposing it |
| `updates.merge` | `review` (`review`, `automatic`) | Whether a person merges update PRs or GitHub auto-merges after required checks pass |
| `updates.pause` | `""` | Non-empty reason pauses all automatic update PRs for the client (e.g. during rollback or change freeze) |
| `environments.<env>.version` | Required (`""` or `vX.Y.Z`) | Release tag deployed to `dev`, `pilot`, or `prod`; empty until first manual deploy |
| `environments.<env>.since` | `YYYY-MM-DD` | Date this environment moved to `version`, used to calculate soak time |
| `environments.<env>.follows` | unset (`dev` or `pilot`) | Requires the release to run successfully in the leader environment first |
| `environments.<env>.soakDays` | `7` (0–90) | Minimum days the release must soak in `follows` before proposing it here |

## 6. Go live

DESIGN.md 13.1: at least a week in `DryRun`, then `ApprovalOnly` with a pilot group, then `Enforce` for the agreed Auto actions.

The pilot group limits what the kit does to people and devices you choose:

```json
"pilot": { "userGroupId": "<Entra group object ID>", "deviceTag": "<Defender tag>" }
```

Everyone and everything else stays in DryRun, whatever the mode: the incident comment says what would have happened, and nobody is asked about it. So does anything that isn't about one person or device, which is blocking an indicator and closing an incident. An email is only removed when everyone it would be removed from is in the group. Leave out `deviceTag` and no device action runs; the same goes for `userGroupId` and people. Remove the block to act on everyone.

Change `mode` in `soar.config.json` and redeploy, or use `scripts/Set-KillSwitch.ps1` for an immediate change (see the runbook).

Turn on [auditing and health monitoring](https://learn.microsoft.com/en-us/azure/sentinel/enable-monitoring) in the client's Sentinel settings. The weekly report uses it to name data connectors and automation rules that are failing, and says there's no health data until it's on.

## Releases (`release.yml`)

This is how the kit is released. In [your deployment repository](#your-deployment-repository) you only push the kit's tag.

First rename **Unreleased** in [CHANGELOG.md](../CHANGELOG.md) to the tag, for example `## v1.2.0`, and start a new empty one above it. That section becomes the release's notes, which the update proposed to each client shows. Then tag `vX.Y.Z` on `main`. The workflow builds and tests, publishes `soar-responder-<v>.zip`, `main.json`, `soar-workflows-<v>.zip`, `soar-cli-<v>-linux-x64.zip`, `release-manifest.json` (with the commit SHA) and `SHA256SUMS` as a GitHub release. If `DEV_ENABLED=true`, it deploys to `dev` first and blocks the release if that fails.

## To verify in the dev tenant

The first dev deployment (tier `none`, no Defender licences) is described in [dev-testing.md](dev-testing.md), with what it found and fixed. What's left has a test plan each in [tenant-tests.md](tenant-tests.md). Before the first client, do groups 1 to 3, and group 4 or 5 for the licences that client has.
