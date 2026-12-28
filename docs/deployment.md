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

CI and the deploy job run the same check, so a config with a leftover placeholder (the all-zero GUID, `REPLACE`, `contoso` or `example.com`) can't deploy.

| Key in `soar.config.json` | Where it comes from |
|---|---|
| `client` | The folder name |
| `tenantId` | The client's Entra tenant ID |
| `mode` | Leave as `DryRun` |
| `protectedIdentities.groupId`, `approvals.approverGroupId` | `New-ProtectedGroups.ps1` output (section 1a) |
| `protectedIdentities.upnPatterns`, `protectedDevices`, `allowlist` | The answers in `clients/<client>/ONBOARDING.md` |
| `deployment.location` | The Sentinel workspace's region |
| `deployment.sentinelWorkspaceResourceId` | Workspace > Properties > Resource ID |
| `deployment.responderAppClientId`, `deployment.responderAppIdUri` | `New-ResponderAppRegistration.ps1` output (section 1b). Leave the URI empty for `api://soar-responder-<client>` |
| `deployment.teamsTeamId`, `deployment.teamsChannelId`, `deployment.priorityChannelId` | Teams > channel > Get link to channel (`groupId=` and the `19:...@thread.tacv2` part) |
| `deployment.breakGlassAccounts` | The client's break-glass UPNs |
| `deployment.onCallOwnerObjectId` | Optional. Object ID of the on-call owner for High incidents |
| `deployment.deployPrincipalObjectId` | Object ID of the `gh-deploy-<client>` service principal |
| `deployment.deployVaultWriterRoleId` | `secretWriterRole.bicep` output (section 1c) |
| `deployment.sentinelAutomationPrincipalObjectId` | Optional. Object ID of the "Azure Security Insights" service principal |
| `deployment.incidentsHandledBy` | Only with both a pilot and a prod environment: which one Sentinel sends incidents to (see below) |
| `onCall.emailTo` | Optional. Also email every priority card here: a break-glass sign-in, a privileged role assigned outside PIM, a protected account or device, or a High incident nobody decided on or that wasn't fully handled. The email goes out even when Teams is down, so set it |
| `deployment.alertEmailAddresses` | MSP on-call addresses. They're emailed when the kit itself fails. `[]` is allowed, and means nobody is |
| `network.tier`, `network.addressSpace` | `standard` (/24) or `strict` (/23) |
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

**Never run that command again on a live environment.** It has no `soarAppSettings`, so it would reset the app to defaults: `DryRun`, and no protected or approver groups. To replace a runner, delete the VM and deploy the runner on its own:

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

### Permission map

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

Azure roles (Log Analytics Reader, Sentinel Responder, Monitoring Metrics Publisher, Key Vault Secrets User, storage data roles) are assigned by Bicep.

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

First rename **Unreleased** in [CHANGELOG.md](../CHANGELOG.md) to the tag, for example `## v1.2.0`, and start a new empty one above it. That section becomes the release's notes, which the update proposed to each client shows. Then tag `vX.Y.Z` on `main`. The workflow builds and tests, publishes `soar-responder-<v>.zip`, `main.json`, `soar-workflows-<v>.zip`, `soar-cli-<v>-linux-x64.zip`, `release-manifest.json` (with the commit SHA) and `SHA256SUMS` as a GitHub release. If `DEV_ENABLED=true`, it deploys to `dev` first and blocks the release if that fails.

## To verify in the dev tenant

The first dev deployment (tier `none`, no Defender licences) is described in [dev-testing.md](dev-testing.md), with what it found and fixed.

From the build (details in DESIGN.md 19):

- Teams connector "Post adaptive card and wait for a response": the response shape (`responder.userPrincipalName`, `submitActionId`, `data.*`), whether the timeout accepts an expression, and the post-card path.
- Whether the Logic App needs the `AzureConnectors` service tag (`allowAzureConnectorsTag`).
- Flex Consumption: Easy Auth with public access off, Durable on identity-based storage, the publish API over the private endpoint, and `FunctionAppLogs` for the zero-invocations alert.
- Logic App Standard on private storage (content share settings).
- Built-in Azure Policy IDs, and the automation rule product-name values.
- `listCallbackUrl` through `hostruntime` at api-version 2024-04-01.
- App-only `forceChangePasswordNextSignIn` with `User-PasswordProfile.ReadWrite.All` (Learn names it least-privileged for app-only; the directory-role rule is for delegated calls). Check it against users with admin roles.
- `GET machines/{id}` with `Machine.Read.All` (Learn lists only `Machine.ReadWrite.All` for that endpoint).
- The Advanced Hunting column and ActionType names the phishing and sign-in queries use.
- Custom details shape for the 7.9 rule (the parser reads `alerts[].properties.additionalData["Custom Details"]`).
