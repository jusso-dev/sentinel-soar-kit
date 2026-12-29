# Architecture: components, permissions and security boundaries

This is the reference for what the Sentinel SOAR kit deploys into a client tenant, which identity can do what, and where the trust boundaries sit. It describes the code and Bicep as built (Dec 2026). `DESIGN.md` has the reasoning and history behind each choice; this document only states the result.

Sections 1 to 9 are the security reference: what is deployed, who can do what, and where the boundaries are. Sections 10 to 17 explain how it works inside: the responder's functions and layers, the orchestration, the action pipeline, each playbook, where state lives, observability, configuration and the local harness. Section 18 covers the phishing starter sample, and section 19 JSON playbooks and GitOps. The diagrams were drawn before section 19 was built and don't show it. The threat model (STRIDE per data flow, attack paths, blast radius by identity, and every security control in one list) is in [threat-model.md](threat-model.md).

PDFs: this document with every diagram, [architecture.pdf](architecture.pdf) (A4), and the diagrams alone at full size, [architecture-diagrams.pdf](architecture-diagrams.pdf) (A3 landscape, one per page).

The diagrams use the official Azure icon set and are generated from `docs/architecture/render.py`. Regenerate them, and the PDF, after changing `infra/` or `src/`:

```sh
brew install graphviz pandoc weasyprint                  # once
uv run --with diagrams python -I docs/architecture/render.py
docs/architecture/build-pdf.sh
```

Contents:

1. [Solution overview](#1-solution-overview)
2. [Components](#2-components)
3. [Network topology](#3-network-topology)
4. [Identities and permissions](#4-identities-and-permissions)
5. [Trust boundaries](#5-trust-boundaries)
6. [Incident and approval flow](#6-incident-and-approval-flow)
7. [Deployment path](#7-deployment-path)
8. [Defence in depth: the controls that limit a mistake](#8-defence-in-depth-the-controls-that-limit-a-mistake)
9. [Residual risks and open items](#9-residual-risks-and-open-items)
10. [Inside the responder](#10-inside-the-responder)
11. [The orchestration](#11-the-orchestration)
12. [The action pipeline](#12-the-action-pipeline)
13. [Playbook catalogue](#13-playbook-catalogue)
14. [Data, state and retention](#14-data-state-and-retention)
15. [Observability and detections on the kit](#15-observability-and-detections-on-the-kit)
16. [Configuration flow](#16-configuration-flow)
17. [Local development harness](#17-local-development-harness)
18. [Phishing starter sample](#18-phishing-starter-sample)
19. [JSON playbooks and GitOps](#19-json-playbooks-and-gitops)

---

## 1. Solution overview

![Solution overview](architecture/img/01-overview.png)

One kit deployment per client, inside that client's own Azure subscription and Entra tenant. Nothing is shared between clients: no common resources, no peered networks, no identity that spans tenants.

1. Defender XDR or a Sentinel analytics rule raises an incident.
2. Sentinel automation rules run the matching thin Logic App workflow.
3. The workflow posts the incident to the responder Function app over a private endpoint, authenticated with its managed identity, and finishes when the responder returns 202.
4. The responder runs a Durable Functions orchestration: enrich, check the guards, decide (run, ask for approval, or skip).
5. Approval-gated steps go to the SOC Teams channel as an adaptive card through the `approval` workflow. The decision comes back to the orchestration over the same private, authenticated path.
6. The responder calls Graph or the Defender for Endpoint API, writes a comment and tags back to the incident, and writes one audit row per step to `SoarAudit_CL`.

## 2. Components

All names follow `infra/main.bicep`. `<client>` is the client name, `<env>` the environment; a short hash suffix makes globally unique names.

### 2.1 In the SOAR resource group (`rg-soar-<env>`)

| Component | Resource | Purpose | Key settings |
|---|---|---|---|
| Responder | Function app `func-soar-<client>-<hash>` on Flex Consumption (`asp-func-soar-<client>`), .NET 10 isolated, Durable Functions | All decisions and every response action | Public network access off (standard and strict tiers); Easy Auth required, 401 on no token; HTTPS only, TLS 1.2; basic publishing credentials off; VNet integration, route all |
| Responder identity | User-assigned managed identity `id-soar-responder` | The only identity that calls Graph, Defender and Sentinel write APIs | See section 4.1 |
| Thin triggers | Logic App Standard `la-soar-<client>-<hash>` on WS1 (`asp-la-soar-<client>`), system-assigned identity | 9 Sentinel-triggered workflows (`notify`, `respond-user`, `respond-device`, `respond-email`, `respond-ioc`, `respond-inbox-rule`, `respond-oauth-consent`, `respond-playbooks`, and `respond-undo`, which people run by hand) and 2 helpers (`approval`, `post-card`) | Inbound: public endpoint restricted to the `AzureSentinel` service tag (optionally `AzureConnectors`), plus a private endpoint; outbound: VNet integration; FTP and basic publishing off; secure inputs and outputs on approval actions |
| API connections | `azuresentinel`, `teams`, `office365` managed connections with access policies for the Logic App identity | Sentinel trigger, Teams cards, optional email | Sentinel connection authenticates with the Logic App identity; Teams and Office 365 are authorised once by `svc-soar-teams` |
| Function storage | `stsoarfn<client><hash>` | Durable Functions state, Flex deployment package, idempotency table (also undo records and run counts), JSON playbook bundle | Shared key access off (identity only); public access off; private endpoints for blob, queue, table and file |
| Logic App storage | `stsoarla<client><hash>` | Workflow runtime and content share | Public access off; private endpoints. Shared key stays on because the Workflow Service Plan can't run without it (policy exemption, DESIGN V3) |
| Key Vault | `kv-soar-<client><hash>` | The two workflow trigger URLs (`approval-workflow-url`, `post-card-workflow-url`), read through Key Vault references | RBAC mode, soft delete, purge protection, public access off, private endpoint |
| Telemetry | Application Insights `appi-soar-<client>` into Log Analytics `law-soar-telemetry` | Traces, exceptions, metrics | Local auth off (Entra only), ingestion and query through AMPLS |
| Private link scope | `ampls-soar-<client>` | Private path to App Insights, the audit DCE and the client's Sentinel workspace | Private endpoint in `snet-private-endpoints` |
| Audit ingestion | DCE `dce-soar-audit-<client>`, DCR `dcr-soar-audit-<client>` | Logs Ingestion API into `SoarAudit_CL` | The responder needs Monitoring Metrics Publisher on the DCR |
| Network | VNet `vnet-soar-<client>`, NSGs, NAT gateway `ng-soar-<client>` (standard) or Azure Firewall Basic `afw-soar-<client>` with route table (strict), 10 private DNS zones | Section 3 | |
| Deploy runner | VM `vm-soar-runner-<client>` (Ubuntu, B2s) | Runs `deploy-client.yml` inside the VNet | No public IP; SSH keys only; inbound from the VNet only; two runners, labelled `soar-deploy,<client>,<environment>` and `soar-killswitch,<client>,<environment>`, no default labels |
| Platform controls | Azure Policy assignments, `CanNotDelete` locks, diagnostic settings, Defender for Storage, metric and log alerts | Section 8 | Built-in policy definitions, deny where available |
| Workbook | `SOAR operations: <client>` | What the kit did, who approved it, what's still in DryRun | Reads `SoarAudit_CL` and `SecurityIncident` with the viewer's own access |

### 2.2 In the client's Sentinel workspace

| Component | Purpose |
|---|---|
| Automation rules (Bicep `sentinelAutomationRules.bicep`) | Order 1: label rules for break-glass, privileged role and OAuth consent incidents, and for incidents the kit raises about itself. Order 2: `notify` on every new incident. Orders 10 and 20: severity triage. Orders 50 to 55: run the `respond-*` workflows. Order 90: `respond-playbooks` on every incident. Orders 50 to 90 also run when an alert is added to an incident. None matches on the title, which Defender changes. |
| Analytics rules (`sentinelAnalyticsRules.bicep`) | Break-glass account sign-in, privileged role assigned outside PIM, risky OAuth consent, and three rules on `SoarAudit_CL`: action attempted on a protected target, runaway automation, failed actions |
| `SoarAudit_CL` custom table | One row per planned step: incident, playbook, action, target, mode, decision, approver, result, error code, correlation ID, idempotency key, duration, Git SHA |

### 2.3 In the client's Entra tenant (created by onboarding scripts, not Bicep)

| Object | Created by | Purpose |
|---|---|---|
| App registration `soar-responder-<client>` (`api://soar-responder-<client>`) with app role `Responder.Invoke` | `New-ResponderAppRegistration.ps1` | Audience for every call into the responder |
| Group `SOAR-Protected-Identities` | `New-ProtectedGroups.ps1` | Accounts automation must never act on (break-glass, admin, service accounts) |
| Group `SOAR-Approvers` | `New-ProtectedGroups.ps1` | Only members can approve a card |
| App registration `gh-deploy-<client>` with a GitHub OIDC federated credential | Client admin, by hand | Deploy identity, no secret |
| User `svc-soar-teams` | Client admin, by hand | Licensed, non-admin account that authorises the Teams and Office 365 connections |
| Custom role "SOAR Key Vault Secret Writer" | `infra/onboarding/secretWriterRole.bicep` | `secrets/setSecret/action` only, so the pipeline can store the workflow URLs without being able to read any secret |

### 2.4 Inside the responder

| Area | What it does |
|---|---|
| Intake (`Triggers/IncidentHttpTrigger`, `Intake/`) | Validates the caller's claims, parses the incident, finds the alerts each playbook is for (`AlertRouting`), and starts one orchestration for the ones it hasn't had yet |
| Orchestration (`Orchestrations/IncidentOrchestrator`, `Core/Workflow`) | Enrich, decide, request approval, wait (30 minutes for High, 4 hours otherwise), run steps, write back |
| Enrichment (`Core/Enrichment`) | Graph user, groups and roles; risky user (P2); Defender machine; TI matches from `ThreatIntelIndicators`; Advanced Hunting for email, clicks and sign-ins |
| Decision engine (`Core/Decisions`) | Turns an enriched incident into planned steps, each marked Auto or Approval |
| Guards (`Core/Guards`) | Protected identity (group, protected role, UPN pattern), protected device (tag, group, list), allowlists, fan-out caps. Run inside every action, not just at planning |
| Actions (`Core/Actions`) | 19 actions, listed in section 12 |
| JSON playbooks (`Core/Playbooks`, `Clients/Content`) | Reads the client's playbooks, matches incidents to them and plans the steps (section 19) |
| Approvals (`Core/Approvals`, `Triggers/ApprovalCallbackTrigger`) | Validates the responder's UPN, approver group membership, enabled account, not self-approval; re-posts the card on an unaccepted response, up to 3 rounds |
| Write-back and audit (`Core/Reporting`, `Clients/Azure/LogsIngestionAuditSink`) | Incident comment and tags; one audit row per step, including steps that never ran |
| Weekly report (`Timers/WeeklyReportTimer`) | Summary card, default Sunday 22:00 UTC |

## 3. Network topology

![Network topology](architecture/img/02-network.png)

One VNet per client, in the client's subscription and the Sentinel workspace's region, never peered to another client. Each client chooses a tier in `soar.config.json` (`network.tier`).

| Subnet | Size | Holds | NSG |
|---|---|---|---|
| `snet-func-integration` | /26 | Function app VNet integration (delegated `Microsoft.App/environments`) | Inbound: VNet only. Outbound: 443/445 to VNet, 443 to `AzureActiveDirectory`, `AzureResourceManager`, `AzureMonitor`, 443 to `Internet`; deny all else |
| `snet-logic-integration` | /26 | Logic App VNet integration (delegated `Microsoft.Web/serverFarms`) | As above, plus TCP 20000 to 30000 inside the subnet for Logic App nodes |
| `snet-private-endpoints` | /27 | Private endpoints: Function, Logic App, 2 storage accounts (blob, queue, table, file), Key Vault, AMPLS | Inbound: 443/445 from the VNet only; deny all else |
| `snet-runner` | /28 | Deploy runner VM | As the integration subnets, plus 80 outbound for the Ubuntu archive |
| `AzureFirewallSubnet`, `AzureFirewallManagementSubnet` | /26 each | Strict tier only | Platform managed |

Strict needs a /23 address space; standard fits a /24.

### 3.1 Inbound

| Target | Who can reach it | How |
|---|---|---|
| Function app | Only callers inside the VNet | Public network access disabled. Private endpoint only. Easy Auth plus a code check on every request (section 5, T4) |
| Function SCM (deploy) | The runner, inside the VNet | SCM access restriction default Deny; private endpoint |
| Logic App | Sentinel automation, and managed connector callbacks | The only public inbound path in the design. Access restrictions allow the `AzureSentinel` service tag (and `AzureConnectors` when `allowAzureConnectorsTag` is set). Workflow triggers also need their SAS signature |
| Storage, Key Vault, App Insights | Only inside the VNet | Public access disabled, private endpoints, private DNS |
| Runner VM | Only from the VNet | No public IP; maintenance through Run Command or Bastion on demand |

### 3.2 Egress

| | standard | strict |
|---|---|---|
| Path | NAT gateway on the integration and runner subnets | Route table `0.0.0.0/0` to Azure Firewall Basic |
| Control | NSG: 443 only, to service tags where one fits, otherwise `Internet` (NSGs can't filter by FQDN) | Firewall application rules: FQDN allowlist, everything else denied and logged |
| Responder allowlist | n/a | `login.microsoftonline.com`, `graph.microsoft.com`, `api.security.microsoft.com`, `management.azure.com`, the audit DCE host, plus `egressAllowlistAdditions` |
| Logic App allowlist | n/a | `login.microsoftonline.com`, `management.azure.com`, `*.common.logic-azure.com`, `*.azure-apim.net` |
| Runner allowlist | n/a | GitHub (`github.com`, `api.github.com`, `codeload`, `*.actions.githubusercontent.com`, `objects` and `pkg` hosts), `packages.microsoft.com`, .NET download hosts, Ubuntu archive (HTTP) |

Private DNS zones linked to the VNet: `privatelink.azurewebsites.net`, `privatelink.{blob,queue,table,file}.core.windows.net`, `privatelink.vaultcore.azure.net`, `privatelink.monitor.azure.com`, `privatelink.oms.opinsights.azure.com`, `privatelink.ods.opinsights.azure.com`, `privatelink.agentsvc.azure-automation.net`. A client with central private DNS can pass `centralPrivateDnsResourceGroupId` and the kit only adds VNet links.

Tier `none` (public Function restricted to the `LogicApps` tag and the Logic App's outbound IPs) exists for test and demo tenants only. It's never offered to clients: `Test-ClientConfig.ps1` refuses it, in CI and before a deployment, unless the config says `network.testTenant: true`.

## 4. Identities and permissions

Principle: separate identities by blast radius, and keep the one identity that can change things in the tenant (`id-soar-responder`) unreachable from the internet and unable to change its own rights.

### 4.1 Runtime identities

![Runtime identities](architecture/img/03-runtime-identities.png)

| Identity | Type | Azure RBAC | Entra app roles | Can't |
|---|---|---|---|---|
| `id-soar-responder` | User-assigned MI | Microsoft Sentinel Responder and Log Analytics Reader on the Sentinel workspace; Storage Blob Data Owner, Queue Data Contributor and Table Data Contributor on the Function storage account; Key Vault Secrets User on the SOAR vault; Monitoring Metrics Publisher on App Insights and the audit DCR | Graph and WindowsDefenderATP, table 4.2 | Write any Azure resource outside Sentinel incidents; grant itself anything; be reached from the internet |
| `la-soar-<client>` | System-assigned MI | Microsoft Sentinel Responder on the workspace (Sentinel trigger connection); Monitoring Metrics Publisher on App Insights | `Responder.Invoke` on `soar-responder-<client>` | Call Graph or Defender; read Key Vault |
| Azure Security Insights (Sentinel service principal) | Microsoft first-party SP | Microsoft Sentinel Automation Contributor on `rg-soar-<env>` | none | Anything beyond running the playbooks |
| `svc-soar-teams` | Licensed user, no admin roles, member of `SOAR-Protected-Identities` | none | Delegated consent for the Teams and Office 365 connections only | Act on anything outside the SOC channel; be targeted by automation |

### 4.2 Responder API permissions

The source of truth is `scripts/SoarPermissionMap.psd1`. A client admin grants these with `Grant-AppRoles.ps1` through PIM; the pipeline only checks them read-only with `Test-AppRoles.ps1` and fails on drift. Roles for a quick win are only granted when the client's config enables it. JSON playbooks add the roles their own actions and facts need, by the same rule.

| API | Role | Granted when | Used for |
|---|---|---|---|
| Graph | `User.Read.All` | Always | User lookup, `transitiveMemberOf` |
| Graph | `GroupMember.Read.All` | Always | Protected-identity and approver group checks |
| Graph | `RoleManagement.Read.Directory` | Always | Active and eligible directory roles (protected role guard) |
| Graph | `ThreatHunting.Read.All` | Always | Advanced Hunting (`security/runHuntingQuery`) |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Always | IOC block and unblock |
| Graph | `SecurityAnalyzedMessage.ReadWrite.All` | `phishing` | Email remediation (soft delete) |
| Graph | `User.RevokeSessions.All` | `phishing`, `riskySignIn`, `riskyOAuthConsent` | Revoke sign-in sessions |
| Graph | `IdentityRiskyUser.ReadWrite.All` | `phishing`, `riskySignIn` | Confirm compromised (needs Entra ID P2) |
| Graph | `User.EnableDisableAccount.All` | `riskySignIn` | Disable account. Can't disable privileged admins, a platform limit under the kit's own guard |
| Graph | `User-PasswordProfile.ReadWrite.All` | `phishing` and `forcePasswordChangeWithoutRiskPolicy` | Force password change at next sign-in (off by default) |
| Graph | `IdentityRiskyUser.Read.All` (satisfied by ReadWrite) | `enrichmentComment` | User risk in the comment |
| Graph | `IdentityRiskEvent.Read.All` | `enrichmentComment`, `riskySignIn` | Risk detections: why a user is at risk (needs Entra ID P2) |
| Graph | `MailboxSettings.ReadWrite` | `inboxRules` | Delete a suspicious inbox rule |
| Graph | `DelegatedPermissionGrant.ReadWrite.All` | `riskyOAuthConsent` | Revoke a per-user OAuth grant |
| Graph | `Application.Read.All` | `riskyOAuthConsent` | App, publisher and scope details on the card |
| WindowsDefenderATP | `Machine.Read.All` | `enrichmentComment`, `deviceMalware` | Machine lookup, tags (protected-device guard) |
| WindowsDefenderATP | `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution` | `deviceMalware` | Device response actions |
| WindowsDefenderATP | `Machine.StopAndQuarantine` | A JSON playbook that uses `quarantine-file` | Stop and quarantine a file |

Not granted on purpose: `Directory.ReadWrite.All`, `User.ReadWrite.All`, `Mail.Send`, `Mail.ReadWrite`, any `RoleManagement.ReadWrite.*`, `AppRoleAssignment.ReadWrite.All`, `Machine.ReadWrite.All`.

### 4.3 Deploy and human access

![Deploy and human access](architecture/img/04-deploy-and-admin-identities.png)

| Identity | Scope | Rights | Can't |
|---|---|---|---|
| `gh-deploy-<client>` (GitHub OIDC, no secret) | `rg-soar-<env>` | Contributor; Role Based Access Control Administrator, conditioned to the roles in 4.1 (condition syntax to verify, DESIGN 8); Resource Policy Contributor; Locks Contributor | Reach any other client's subscription or tenant |
| | Sentinel workspace | Microsoft Sentinel Contributor; Log Analytics Contributor (custom table, rules) | |
| | SOAR Key Vault | SOAR Key Vault Secret Writer (`setSecret` only) | Read any secret |
| | `soar-content` container | Storage Blob Data Contributor, on that container only | Read or change Durable state, idempotency records or the Function package |
| | Entra | Graph `Application.Read.All` (drift check); `Responder.Invoke` (smoke test, only posts while the client is in DryRun or Off) | Grant any app role; call Graph or Defender response APIs |
| Client admin | Entra, through PIM | Runs the onboarding scripts and `Grant-AppRoles.ps1` (`AppRoleAssignment.ReadWrite.All`, held only while active) | Standing access |
| MSP engineers | `rg-soar-<env>` through Azure Lighthouse | Eligible (PIM): Microsoft Sentinel Contributor, Logic App Contributor; deploy group: Contributor. Permanent: Reader; and for the deploy group, User Access Administrator limited to assigning Sentinel Responder and Sentinel Automation Contributor to managed identities, which Lighthouse doesn't allow to be eligible | Owner (Lighthouse can't delegate it); Entra, Graph consent or the Defender portal (Lighthouse doesn't cover them) |

## 5. Trust boundaries

![Trust boundaries](architecture/img/05-trust-boundaries.png)

### 5.1 Boundaries

| ID | Boundary | Trust held | Main controls |
|---|---|---|---|
| B1 | Provider (MSP) tenant | Engineers who support the client | Lighthouse delegation scoped to the SOAR resource group; PIM eligible roles with MFA and justification; no Entra or Defender rights |
| B2 | GitHub | Source, release assets, pipeline definitions | Releases are tags on `main`; environments with required reviewers and a `main`-only deployment branch rule; OIDC instead of secrets; CI runs on a separate runner with no Azure access; actions pinned by SHA |
| B3 | Microsoft multi-tenant services | Sentinel, managed connectors, Teams, Graph, Defender, ARM, Entra | Accepted platform dependency; inbound from them is narrowed by service tag and signature, outbound to them by FQDN allowlist |
| B4 | Client tenant | Entra objects, the Sentinel workspace, the SOAR resource group | PIM for humans; protected-identity and approver groups checked live; policy, locks, diagnostics |
| B5 | Client SOAR VNet | Responder, data stores, runner | No public inbound except the Logic App trigger; private endpoints; NSGs; egress via NAT or firewall |

### 5.2 Crossings

| ID | Crossing | From to | Authentication | Authorisation and validation |
|---|---|---|---|---|
| T1 | MSP engineer to Azure | B1 to B4 | Entra in the MSP tenant, PIM activation | Lighthouse role definitions, resource group scope |
| T2 | Pipeline to Azure | B2 to B4/B5 | GitHub OIDC federated credential on `gh-deploy-<client>` (scope its subject to the client's GitHub environment) | Environment reviewers; job only runs on that environment's own runner (`[soar-deploy, <client>, <environment>]`); RBAC in 4.3 |
| T3 | Sentinel to Logic App trigger | B3 to B5 | Workflow SAS signature in the callback URL | `AzureSentinel` service tag access restriction; Logic App passes the payload on unchanged and does no logic |
| T4 | Logic App to responder | inside B5 | Managed identity token, audience `api://soar-responder-<client>` | Easy Auth: tenant, allowed client app (Logic App client ID), allowed principal (its object ID). Code (`CallerAuthorizer`) re-checks `tid`, `appid`/`azp` and the `Responder.Invoke` role claim before reading the body. `IncidentIntake` binds `IncidentArmId` to the deployment's Sentinel workspace (`AllowedWorkspaceResourceId`, 403 otherwise). Payload validated (UPN, GUID, machine ID, IP, hash formats) |
| T5 | Responder to Microsoft APIs | B5 to B3 | Managed identity tokens per resource | App roles in 4.2; egress allowlist (strict) |
| T6 | Logic App to Teams and email | B5 to B3 | `svc-soar-teams` connection | Posts only to the configured team and channel IDs; approvals card is the only interactive element |
| T7 | Responder to Entra | B5 to B4 | Managed identity | Read-only checks: approver group, protected group, directory roles. Done live on every action, never trusted from the card |
| T8 | Admin grants | B4 | Client admin through PIM | One-off `Grant-AppRoles.ps1`; pipeline only reads |

### 5.3 What incident data is trusted

Nothing in an incident payload is trusted. Entity values are format-validated before use (`Core/Validation/EntityValidator`), KQL is parameterised, card text is length-limited and stripped of control characters, and the only link taken from the payload (the incident URL) must pass a URL check before it goes on a card. A crafted alert can at most cause the responder to propose an action on an entity named in it; the guards and approval still apply.

## 6. Incident and approval flow

![Incident and approval flow](architecture/img/06-incident-flow.png)

1. Automation rule runs a `respond-*` workflow when an incident is created or gains an alert (or `notify`, once, for every new incident).
2. The workflow POSTs to `/api/incidents/{playbookType}` with its managed identity and fails its run if the responder doesn't return 202, so failures show in Sentinel and the Logic App run-failure alert.
3. The responder starts (or dedupes) the orchestration, narrows the incident to the entities on the matching alerts, enriches and plans.
4. Approval-gated steps: the responder calls the `approval` workflow with the card and the orchestration instance ID. The URL comes from Key Vault; the workflow builds the callback URL itself from its own app settings.
5. The card is posted to the SOC channel and the workflow waits. It lists every action it covers; a plan of more than 20 takes several cards, one after the other.
6. An approver responds.
7. The workflow POSTs the decision to `/api/approvals/{instanceId}` with its managed identity (same T4 checks). The responder accepts it only for a running instance.
8. The responder re-validates the approver (UPN resolves, account enabled, member of `SOAR-Approvers`, not a target of the card). A response from anyone else re-posts the card for the remaining time, up to 3 rounds. Each action then re-checks the kill switch mode, the guards and its idempotency key before calling Graph or Defender.
9. Comment and tags on the incident (`soar-actioned`, `soar-approved-by:<upn>`, `soar-skipped:<reason>`, `soar-failed`), and an audit row per step, including steps that timed out or never ran.

Timeouts: 30 minutes for High, 4 hours otherwise. A timeout takes no action. The responder then posts a card listing what wasn't done, to the priority channel for a High incident and the SOC channel otherwise.

## 7. Deployment path

![Deployment path](architecture/img/07-deployment.png)

`deploy-client.yml`, started by `gitops.yml` (section 19) or by hand with a client and a release tag. It stops if the kill switch is on:

1. Runs on that client's runner inside its VNet, in the `<client>-pilot` or `<client>-prod` GitHub environment (required reviewers).
2. Signs in as `gh-deploy-<client>` through OIDC. Nothing is stored on the runner between jobs.
3. Bicep pass 1 without automation rules (Sentinel checks that a rule's playbook exists).
4. Publishes the Function package to the Flex publish endpoint over the private SCM path.
5. Zip deploys the Logic App workflows.
6. Bicep pass 2 with the automation rules.
7. Writes the two workflow trigger URLs to Key Vault (set-only role), refreshes Key Vault references and restarts.
8. Publishes the client's JSON playbooks.
9. `Test-AppRoles.ps1` fails the run if app role grants drift from the release.
10. Smoke test, only if the client is in DryRun or Off.

Release assets come from a tag on `main` and include `SHA256SUMS`. Infra, scripts and schemas are checked out at the tag; client config comes from `main` only (deployment branch rule).

The Aspire AppHost (`src/Soar.AppHost`) is a local development harness only. It refuses publish mode and is not a deploy path; `infra/main.bicep` through this pipeline is the only way the kit reaches Azure ([development.md](development.md#run-with-aspire)).

## 8. Defence in depth: the controls that limit a mistake

| Layer | Control | Where |
|---|---|---|
| Kill switch | `Soar__Mode` = `Enforce`, `ApprovalOnly`, `DryRun` (default if missing) or `Off`, re-read on every action; per-action `Enabled` switches; disable automation rules; disable the Logic App. While it's on, deployments are refused, so an automatic one can't undo it | `SoarOptions`, `Set-KillSwitch.ps1`, runbook |
| Protected identities | Group `SOAR-Protected-Identities`, 12 default protected directory roles plus any configured (active or eligible), the account Entra Connect syncs with, UPN patterns. Checked inside every action; a failed lookup refuses the action (`guard-error`) | `Core/Guards` |
| Protected devices | MDE tag `soar-no-isolate`, protected device groups, named list | `Core/Guards` |
| Runaway limit | A JSON playbook that runs more than 25 times in an hour (configurable) needs approval for everything. A count that fails means the same | `JsonPlaybookService` |
| Fan-out caps | 5 users, 10 devices, 20 indicators per incident; above that, approval is forced | `DecisionEngine` |
| Approval | Named approver in `SOAR-Approvers`, no self-approval, re-validated in code | `Core/Approvals` |
| Idempotency | `sha256(incident + action + target)` in Table Storage, which runs out after 4 or 24 hours for actions that can need doing again; a lease, so two runs that reach the same action at once run it once; one orchestration per incident, type and set of alerts; an alert ledger, so no alert is handled twice; pending Defender actions checked first | `ResponseActionBase`, Durable instance IDs |
| Least privilege | Per-quick-win app roles; separate deploy and runtime identities; set-only vault role | Section 4 |
| Audit | `SoarAudit_CL` (one row per step), App Insights with correlation IDs, Entra audit log and Defender action centre as independent records | Section 2.2 |
| Detection on the kit itself | Analytics rules: action on a protected target, runaway automation, failed actions. Metric alerts: Logic App run failures, Function exceptions; log alert: zero invocations | `sentinelAnalyticsRules.bicep`, `monitoringAlerts.bicep` |
| Platform | Azure Policy (public access off, TLS, shared key off, Key Vault RBAC and purge protection, allowed locations), `CanNotDelete` locks, diagnostic settings to Sentinel, Defender for Storage, optional Defender for Cloud plans | `policy.bicep`, `locks.bicep`, `diagnostics.bicep` |

## 9. Residual risks and open items

The full list, with threat IDs and recommended hardening, is in [threat-model.md section 8](threat-model.md#8-residual-risks-and-recommended-hardening).

| Item | Why it remains | Mitigation |
|---|---|---|
| Logic App has a public endpoint | Sentinel calls the trigger from Microsoft's service, not the client VNet | Service tag restriction, SAS signature, no logic in the workflow, responder still requires its own token |
| `AzureSentinel` and `AzureConnectors` tags are shared by every Azure customer | Platform limitation | The SAS signature and the responder's Entra checks are the real control; the tag only narrows noise |
| Logic App storage keeps shared key access | Workflow Service Plan requirement | Private endpoints, public access off, policy exemption scoped to that one account |
| Standard tier egress allows 443 to `Internet` | NSGs can't filter by FQDN; no confirmed service tag for the Defender API | Choose strict where the client needs FQDN control |
| `svc-soar-teams` is a user account | The Teams connector needs a licensed user | No admin roles, protected group, channel membership only; consider Conditional Access for it |
| Managed identities can't be targeted by Conditional Access | Microsoft platform limit | No public inbound path, egress control, least privilege, guards, kill switch, quarterly access reviews |
| `MailboxSettings.ReadWrite` is tenant-wide | Graph has no narrower app role for rule deletion | Only granted with `inboxRules`; scope with Exchange RBAC for Applications where possible (to verify) |
| Not yet proven against a tenant with Defender licences | The dev tenant has none | `docs/dev-testing.md` lists what was proved and `docs/tenant-tests.md` how to test what's left |

## 10. Inside the responder

![Inside the responder](architecture/img/08-responder-runtime.png)

`func-soar-<client>` hosts one .NET 10 isolated worker (`src/Soar.Responder`) on Flex Consumption (FC1, up to 10 instances, 2048 MB). It has three entry points, one Durable orchestrator and six activities. Durable's built-in HTTP management APIs are not exposed.

| Function | Trigger | What it does |
|---|---|---|
| `IncidentHttpTrigger` | HTTP POST `/api/incidents/{playbookType}` | Caller check before reading the body, known playbook (404 otherwise), body at most 4 MiB UTF-8 bytes including chunked streams (413), parse (400 on a bad payload), Sentinel workspace check (403 if outside `AllowedWorkspaceResourceId`), then start or dedupe the orchestration. Returns 202 whether the run is new or already exists, so a Logic App retry never fails (or 503 on `respond-playbooks` if playbooks aren't available yet) |
| `ApprovalCallbackTrigger` | HTTP POST `/api/approvals/{instanceId}` | Caller check before reading the body, body at most 64 KiB UTF-8 bytes including chunked streams (413), `responderUpn` required (400), instance must be Running or Pending (404), then raises the `ApprovalDecision` event and returns 202 |
| `WeeklyReport` | Timer `%Soar:Report:Schedule%` (default `0 0 22 * * 0`, Sunday 22:00 UTC) | Weekly summary card, and email if configured (section 15) |
| `IncidentOrchestrator` | Durable orchestration | Runs `IncidentWorkflow` (section 11) |
| `PlanActivity`, `RequestApprovalActivity`, `ValidateApprovalActivity`, `RunStepActivity`, `AuditNotRunActivity`, `WriteBackActivity`, `ConfirmActivity`, `WriteConfirmationActivity` | Durable activities | Thin wrappers over `WorkflowServices` and `ApprovalValidator` |

Both HTTP triggers are `AuthorizationLevel.Anonymous`, which only means no function key: Easy Auth rejects a request without a valid token for `api://soar-responder-<client>`, and `CallerAuthorizer` then re-checks tenant, client app and the `Responder.Invoke` role from the `X-MS-CLIENT-PRINCIPAL` header (401 when missing, 403 when refused). The check is skipped only when `Soar:Callers:AllowUnauthenticatedLocal` is set and the host environment is Development, which Azure never is.

The code is in three layers:

| Project | Holds | Depends on |
|---|---|---|
| `Soar.Responder` | Function triggers, the orchestrator, activities, intake, offline clients for local runs | Core, Clients, ServiceDefaults |
| `Soar.Core` | All logic, no I/O: parsing, validation, enrichment sources, the decision engine, JSON playbooks, guards, the 19 actions, approvals, cards, comment builder, weekly report, options. Talks to the outside only through the interfaces in `Abstractions/Clients.cs` | nothing in the kit |
| `Soar.Clients` | The implementations of those interfaces: Graph, Defender, Sentinel (ARM write-back, Log Analytics queries), the two workflow clients, the Logs Ingestion audit sink and the Table Storage idempotency store | Core |
| `Soar.ServiceDefaults` | OpenTelemetry and health checks for the Aspire harness only; a no-op unless `SOAR_ASPIRE_HOSTED` is set | nothing in the kit |

`Soar.Core` folders:

| Folder | Contents |
|---|---|
| `Parsing` | `SentinelIncidentParser`: Sentinel incident payload to `IncidentContext` |
| `Validation` | `EntityValidator` (UPN, GUID, machine ID, IP, hash, URL formats), `IpRange` |
| `Enrichment` | `EnrichmentService` and 10 sources: protected account, threat intel, user, sign-in, device, file, related incident, email, inbox rule, OAuth grant |
| `Decisions` | `DecisionEngine`, `PlannedStep`, `ResponsePlan`, fan-out caps |
| `Guards` | `ProtectedIdentityGuard`, `ProtectedDeviceGuard`, `AllowlistGuard` |
| `Actions` | `ResponseActionBase` (section 12) and the 19 actions |
| `Playbooks` | JSON playbooks (section 19): the reader, conditions, planner and catalogue |
| `Approvals` | `ApprovalRequest`, `ApprovalDecision`, `ApprovalValidator` |
| `Workflow` | `IncidentWorkflow` (orchestration logic, testable without Durable), `WorkflowServices` |
| `State`, `Audit` | Idempotency key and store interface; `AuditRecord` and sink interface (in-memory fallbacks) |
| `Cards`, `Reporting`, `Reports` | Adaptive cards, the incident comment, `WeeklyReportService` |
| `Queries` | KQL for hunting and the weekly report, with escaping helpers |
| `Security` | `CallerAuthorizer` |
| `Options`, `Model` | `SoarOptions` and every sub-option; names, enums, `ModePolicy` |

### 10.1 Outbound calls

| API | Base URL | Token scope | Client classes |
|---|---|---|---|
| Microsoft Graph | `https://graph.microsoft.com/v1.0/` | `https://graph.microsoft.com/.default` | `GraphUserDirectory`, `GraphIdentityResponseClient`, `GraphEmailRemediationClient`, `GraphUserProfileClient`, `GraphMailboxRuleClient`, `GraphOAuthGrantClient`, `GraphHuntingClient` |
| Defender for Endpoint | `https://api.security.microsoft.com/api/` | `https://api.securitycenter.microsoft.com/.default` | `DefenderClient` |
| Azure Resource Manager | `https://management.azure.com/` | `https://management.azure.com/.default` | `SentinelIncidentWriter` (incident comments, labels, close) |
| Log Analytics | workspace query endpoint, through AMPLS | Azure Monitor | `LogAnalyticsClient`, `ThreatIntelLookup` |
| Logs Ingestion | the audit DCE, through AMPLS | Azure Monitor | `LogsIngestionAuditSink` |
| Logic App workflows | Key Vault-referenced trigger URLs | SAS in the URL | `ApprovalWorkflowClient`, `NotificationWorkflowClient` |

Tokens come from `ManagedIdentityCredential` pinned to the client ID of `id-soar-responder`; `DefaultAzureCredential` (with managed identity excluded) is used only when no client ID is set, which is local development. `JsonApiClient` refuses an `@odata.nextLink` that points at another scheme, host or port.

Every HTTP client shares one resilience policy (`Soar.Clients/Http/RetryPolicy.cs`):

| Response | Retried? |
|---|---|
| 429 | Always, any method, honouring `Retry-After` |
| 5xx, 408, connection errors, timeouts | GET, HEAD, and POSTs that only read (hunting queries, group checks). A POST that changes something (isolate, disable, block) is never retried on these, because the first attempt may have succeeded; idempotency and the operator decide instead |
| Limits | 4 retries with jitter, 60 s per attempt, 3 minutes in total, circuit breaker sampled over 2 minutes. Being throttled doesn't trip it, and a call it holds back was never sent, so that one is tried again whatever it does |

## 11. The orchestration

![The orchestration](architecture/img/09-orchestration.png)

There is one orchestration per incident, playbook and set of alerts. The instance ID is `{playbook}-{first 32 hex of sha256(incident ARM ID, playbook, alert IDs)}`. `notify` leaves out the alerts, so it runs once per incident, and once more if the incident turns High later. That second run posts a card only if there was none.

**Alerts added later.** Before starting anything, `AlertRouting` compares the alerts the playbook is for with the alert ledger. New ones get a run of their own, marked as a follow-up. An alert keeps its ID when Defender merges incidents, so one that moved here isn't new. The ledger is written before the run starts: if starting fails, the Logic App's retry finds the row and leads back to the same run.

**Which entities.** The payload lists entities for the whole incident. When a run is about only some of its alerts, `AlertEntityScope` reads those alerts from `SecurityAlert` and removes everyone else. If it can't, nobody is removed and `PlanRules` makes every action on an entity ask first. `PlanRules` also stops such a run closing the incident, and applies the fan-out caps to the whole incident.

`DurableOrchestrationGateway.StartIfNewAsync` starts it only if no instance exists or the previous one is `Failed` or `Terminated`; a completed run stays done, and a lost race on a parallel start is treated as already started. The correlation ID (a new GUID) is returned in the 202, stamped on every audit row, card and comment, and used in log templates.

1. **`PlanActivity`** narrows and enriches the incident, runs the decision engine, drops steps already done or already on an open approval card, checks the guards of each step it would ask about and refuses it there and then when the answer is definite (protected, allowlisted, not found), so nobody approves something the kit won't do, and captures the mode and approval timeout once, so the plan can't change mid-run.
2. **Mode Off** returns immediately: no actions, no cards, no write-back.
3. **Each planned step** is resolved by `ModePolicy`:

   | Mode | Auto step | Approval step | Notify step |
   |---|---|---|---|
   | `Off` | skip | skip | skip |
   | `DryRun` | pipeline without the API call | pipeline without the API call, no card | runs |
   | `ApprovalOnly` | approval | approval | runs |
   | `Enforce` | runs | approval | runs |

4. **Approval rounds** (up to 3) for the collected steps, against one deadline (30 minutes for High, 4 hours otherwise, `Soar:Approvals`):
   - `RequestApprovalActivity` posts the card through the `approval` workflow with the time left (at most 20 steps per card, posted one card at a time against the shared deadline). If posting fails, its `asked-` lease is released so another run or retry can ask, and every gated step on that card is recorded as Failed `approval-request-failed`.
   - The orchestration waits on `WaitForExternalEvent("ApprovalDecision")`. A timeout skips every gated step with `timed-out`; no action is taken. When Teams didn't take the card, the `approval` workflow says so and the steps end as `approval-request-failed` at once.
   - `ValidateApprovalActivity` re-checks the approver in Entra (section 6, step 8). A response from a non-approver, from a target of the card, or a failed approver lookup (`guard-error`) re-posts the card for the remaining time (up to 3 rounds); any other refusal skips every gated step with its code (default `denied`).
   - Approved steps run in order with `ApprovedBy` set to the approver's UPN. `RunStepActivity` first reads the incident again: if it was closed as a false positive or benign since the run started, the step is skipped with `incident-closed`, and step 6's card tells the approver. A merged incident, one this kit closed, or one that can't be read within 5 seconds doesn't stop it. It also looks at the playbook again: one that was switched off, deleted or set to DryRun since is skipped with `playbook-off`, and the approver gets the card. Neither check stops a step this run had already begun when the app stopped, for the actions that can tell their own work: not soft delete, a forced password change or revoking sessions.
5. **`AuditNotRunActivity`** writes one audit row for every step that never ran (`skip:<code>` or `fail:<code>`), separated so a retried comment never duplicates audit rows; **`WriteBackActivity`** then writes the incident comment and the labels. A label failure is logged, not fatal.
6. **A card for what wasn't done** (`NotDoneCard`), when a response action hit a protected target, failed, couldn't be checked, or never got a decision. A denial is a decision, and tags, tasks and closing don't count. It's a `notify-teams` step, so it goes through the action pipeline: `Off` and `actions.NotifyTeams` stop it, and it's audited. A protected target or a High incident goes to the priority channel. The same actions on the same targets are posted once per incident; an unanswered approval, or an approved action that went wrong, once per run and set of actions, so one that Defender reports as failed minutes later gets a card of its own. While Teams is down the email goes to on-call once and the card is tried again. It runs even when the write-back fails, and comes after it so that runs in progress replay the same after an update. When the comment couldn't be written and something was done, a last card lists that, after step 7.
7. **Did it take effect?** Defender answers "accepted" to isolate, restrict and quarantine, and does them later. After a run that submitted one, **`ConfirmActivity`** reads the machine action after 1, 5 and 15 minutes (Durable timers), and **`WriteConfirmationActivity`** adds a second, short comment. An action that ended as Failed, TimeOut or Cancelled is audited as Failed `not-applied`, and its idempotency record, undo record and `asked-` lease are cleared, so a later alert can do it again. That it failed is kept, so an activity that runs twice still reports it. One still pending keeps its records, because Defender applies it when the device is back; before a later run calls it "already done", it looks again. Either way step 6's card goes out for it. Undoing one is checked the same way, and an undo that failed goes back on the list, so the undo playbook offers it again. Scans and investigation packages contain nothing, so nobody waits for them.

Retries: `PlanActivity`, `RequestApprovalActivity`, `ValidateApprovalActivity`, `AuditNotRunActivity`, `WriteBackActivity`, `ConfirmActivity` and `WriteConfirmationActivity` retry 3 times (5 s first interval, backoff ×2). `RunStepActivity` has no Durable retry; a response action must not be repeated blind, so idempotency and the HTTP policy handle it. An exception from a step becomes Failed `activity-failed` and the remaining steps and the write-back still run.

## 12. The action pipeline

![The action pipeline](architecture/img/10-action-pipeline.png)

Every response action derives from `ResponseActionBase`, which runs the same checks in the same order. Each check is repeated inside the action, at execution time, not only at planning.

| Step | Check | On refusal |
|---|---|---|
| 1 | Kill switch: the mode is not `Off` (a JSON playbook's own mode applies when it's stricter than `Soar:Mode`), and `Soar:Actions:<Name>:Enabled` is not false. Options are re-read for every action, so flipping the mode stops actions already queued | `disabled` |
| 2 | Idempotency: `sha256(upper(incident ARM ID), action, upper(target))`. A repeat returns the stored result and does nothing, for as long as it counts as done ([DESIGN.md](../DESIGN.md) 9.4). If the lookup itself fails, the action does not run | `duplicate`, or Failed `idempotency-error` |
| 3 | Guards, failing closed: protected identity (group, protected directory role active or eligible, UPN pattern), protected device (tag, group, list), allowlists, target format | Skipped with the guard code, e.g. `protected`, `guard-error` |
| 4 | Approval: an approval-gated action never runs without a named approver | Skipped |
| 5 | `DryRun`: everything above, then stop without the API call | `dry-run` |
| 6 | Claim a 10-minute lease (`doing-` partition) and re-check idempotency so two concurrent runs execute once; the lease is always released in `finally` (with `CancellationToken.None`) even on cancellation or failure | `already-pending`, `duplicate`, or Failed `idempotency-error` |
| 7 | Execute the Graph or Defender call. If the answer gets lost, or the app stopped in the middle, disabling a user, confirming one compromised, the device actions, blocks, and removing an inbox rule or an app's consent look for what this same run already did and report that. Otherwise a timeout is reported with a note that the request may still have been processed | Failed, with the error code |
| 8 | Store any undo record, then the idempotency record (on success only; a failed write is logged and only risks a harmless repeat). It names the run and step, so a step that Durable repeats after a crash returns its own result and is followed up. Any other is `Duplicate`. All of this happens, even if the app is stopping. Then write one audit row. It can arrive twice when its answer gets lost or the app stops right then, so the weekly report and the workbook count each action of a run once | An audit write failure is logged with the correlation ID and doesn't hide the result |

Actions:

| Action | API | Target |
|---|---|---|
| `revoke-sessions` | Graph `revokeSignInSessions` | user |
| `disable-user` | Graph `accountEnabled = false` | user |
| `confirm-compromised` | Graph Identity Protection | user |
| `force-password-change` | Graph password profile | user |
| `isolate-device`, `run-av-scan`, `collect-package` | Defender for Endpoint machine actions (pending actions are checked first) | device |
| `block-indicator` | Defender for Endpoint indicators | file hash, URL, IP, domain |
| `soft-delete-email` | Graph `security/analyzedEmails` remediation | message |
| `delete-inbox-rule` | Graph mailbox rules | rule |
| `revoke-oauth-grant` | Graph `oauth2PermissionGrants` | grant |
| `restrict-app-execution` | Defender for Endpoint `restrictCodeExecution` | device |
| `quarantine-file` | Defender for Endpoint `StopAndQuarantineFile` (also refused for an allowlisted hash) | file on a device |
| `add-incident-task`, `tag-incident`, `assign-incident`, `set-incident-severity`, `close-incident` | ARM Sentinel incident | incident |
| `notify-teams` | `post-card` workflow | SOC channel, and optionally email |

Actions that can be reversed leave an undo record. The `respond-undo` workflow, run by hand from an incident, puts them all on one approval card and reverses them once approved. A step another incident has asked for since the card was posted is skipped with `relied-on`. If a reversal goes wrong, the kit first looks whether it was done after all, or whether there's nothing left to reverse: a block that's gone, or an isolation the device never started on, which it cancels. Only what still stands stays on the list. The card also names other incidents that rely on the same containment, from 90 days of `SoarAudit_CL`, or says that it couldn't look.

## 13. Playbook catalogue

![Playbook catalogue](architecture/img/11-playbooks.png)

Each Sentinel automation rule runs one thin workflow when an incident is created. The rules from order 50 up have a twin that runs when an alert is added to an incident. Every workflow does the same two things: POST the incident to `/api/incidents/<playbook>` with its managed identity, and fail the run unless the responder returns 202. All the logic is in the responder. A quick win that is switched off deploys its rule disabled rather than removing it, and the responder checks the same switch in code.

| Order | Rule | Condition | Workflow | Quick win | Planned actions (Enforce defaults) |
|---|---|---|---|---|---|
| 1 | Label rules | Incident from the kit's own analytics rules | none | `breakGlassPage`, `privilegedRoleOutsidePim`, `riskyOAuthConsent` | Add `soar-breakglass`, `soar-privileged-role` or `soar-oauth-consent` |
| 2 | Notify: every new incident | none | `notify` | any of `enrichmentComment`, `severityNotify`, `breakGlassPage`, `privilegedRoleOutsidePim`, `noiseReduction` | `close-incident` when every alert is known benign (`noiseReduction`), otherwise a Teams card: priority card for break-glass and PIM labels, High always, Medium within business hours |
| 10, 20 | Triage | High, Medium (and severity raised to High) | none; `notify` when raised to High | `severityNotify` | Labels `sev-high` / `sev-medium`, owner for High |
| 50 | Respond: compromised user | Entra ID Protection, Defender for Identity or Defender for Cloud Apps alert with an Entra account | `respond-user` | `riskySignIn` | `revoke-sessions` auto; `confirm-compromised` auto for High, approval otherwise (P2 only); `disable-user` approval, High only |
| 51 | Respond: compromised device | Defender for Endpoint, Medium or High | `respond-device` | `deviceMalware` | `run-av-scan` and `collect-package` auto, `isolate-device` approval, per host with a machine ID; file hashes with a TI match blocked |
| 52 | Respond: phishing | Defender for Office 365. The responder checks for phishing and malware alerts | `respond-email` | `phishing` | Nothing found: tag `soar-clean` and leave it to a person, or close as false positive (if `closeClean`, off by default). Malicious: `soft-delete-email` auto under the copy cap (200), approval above. Users who clicked: `revoke-sessions`, `confirm-compromised`, `force-password-change` (if enabled), all approval. Sender block stays manual |
| 53 | Respond: known-bad indicator | IP, URL or file hash entity | `respond-ioc` | always on | `block-indicator` only with a TI match: hashes and URLs auto, IPs and domains approval |
| 54 | Respond: inbox rule or forwarding | Defender for Office 365 or Cloud Apps. The responder checks for inbox rule and forwarding alerts | `respond-inbox-rule` | `inboxRules` | `delete-inbox-rule` approval per suspicious rule; mailbox forwarding is a manual note |
| 55 | Respond: risky OAuth consent | The kit's consent rule, App Governance, or Cloud Apps. The responder checks for consent alerts | `respond-oauth-consent` | `riskyOAuthConsent` | `revoke-oauth-grant` approval (high-risk scopes only) and `revoke-sessions` approval per user. Disabling the service principal stays manual |
| 90 | Respond: JSON playbooks | none | `respond-playbooks` | always on | Every JSON playbook the client has switched on whose own trigger matches (section 19) |

![Adding a playbook](architecture/img/16-extending.png)

To add a playbook, see [extending.md](extending.md): `scripts/New-SoarPlaybook.ps1` creates the workflow from `notify`, and `templates/` has the plan method, automation rule and tests to copy.

After planning, the fan-out caps (5 users, 10 devices, 20 indicators per incident) turn every Auto step of that kind into an approval step, and then the mode applies (section 11). Two helper workflows serve the responder: `approval` (posts the card, waits for the response with the card's timeout, POSTs the decision back) and `post-card` (posts a card to the normal or priority channel, optionally emails, returns 502 if Teams fails so the responder records it).

## 14. Data, state and retention

![Data and state](architecture/img/12-data-and-state.png)

| Store | Where | Contents | Access |
|---|---|---|---|
| Durable task hub `SoarResponder` | `stsoarfn` tables (`SoarResponderInstances`, `SoarResponderHistory`), queues and blobs | Orchestration state, history, pending approvals (the external event wait) | `id-soar-responder` only; shared key off |
| `SoarIdempotency` table | `stsoarfn` | PartitionKey = first 2 hex of the key, RowKey = key; `Status`, `Message`, `ExternalId`, `ErrorCode`, `At`. Leases are in `doing-` and `asked-` partitions | `id-soar-responder` only |
| Undo records and run counts | Same table, partitions `undo-<hash>` and `runs` | What was done and how to reverse it, for each incident; how often each JSON playbook ran this hour | `id-soar-responder` only |
| Alert ledger | Same table, partitions `alert-<hash>` and `asked-<hex>` | Which run of which playbook had each alert, and which steps are on an approval card that hasn't timed out | `id-soar-responder` only |
| JSON playbook bundle | `stsoarfn` container `soar-content`, blob `playbooks.json` | The client's playbooks with their modes, tenant ID and Git commit. No secrets | Deploy identity writes, responder reads |
| Flex deployment package | `stsoarfn` container `app-package` | The published Function zip | Deploy identity writes, the host reads |
| Logic App runtime | `stsoarla` | Workflow run state and content share | Logic App (shared key, see section 9) |
| Key Vault `kv-soar` | Secrets `approval-workflow-url`, `post-card-workflow-url` | Workflow trigger URLs (SAS), seeded as `https://workflow-url-pending.invalid/` and set by the pipeline | Responder reads through Key Vault references; pipeline set-only |
| `SoarAudit_CL` | Client Sentinel workspace, through DCE and DCR | `TimeGenerated`, `IncidentId`, `Playbook`, `Action`, `Target`, `Mode`, `Decision`, `ApprovedBy`, `Result`, `ErrorCode`, `CorrelationId`, `IdempotencyKey`, `DurationMs`, `GitSha`. 90 days interactive, 730 days total | Responder writes (Monitoring Metrics Publisher on the DCR); SOC reads |
| Incident comments and labels | Client Sentinel workspace | `soar-actioned`, `soar-approved-by:<upn>`, `soar-skipped:<reason>`, `soar-failed`, triage labels | Responder (Sentinel Responder role) |
| Application Insights | `law-soar-telemetry`, 30 days | Host and `ILogger` output, requests and exceptions unsampled, Entra auth only | Through AMPLS |

Incident payloads are held in Durable state and in the Logic App run history (the trigger body), both inside the client's storage accounts; the audit row keeps only the fields above. The kit keeps no secrets of its own: the two workflow URLs are the only secret values, and they live in Key Vault.

## 15. Observability and detections on the kit

![Observability](architecture/img/13-observability.png)

The kit is watched the same way it watches the tenant: from Sentinel.

| Signal | Source | Condition | Goes to |
|---|---|---|---|
| `alert-<prefix>-logic-run-failures` | Logic App metric `WorkflowRunsCompleted`, status Failed | Any, every 5 minutes, severity 1 | Action group `ag-<prefix>-oncall` (email) |
| `alert-<prefix>-function-exceptions` | App Insights `exceptions/count` | Above 5 in an hour (configurable), every 15 minutes, severity 2 | Same |
| `alert-<prefix>-zero-invocations` | Log search on the Sentinel workspace | Incidents in the last 4 hours but no `IncidentHttpTrigger` invocation, hourly, severity 1, no auto-mitigate | Same |
| `alert-<prefix>-playbook-rejected` | Log search on the Sentinel workspace | Function app logged a rejected JSON playbook or unreadable bundle, hourly, severity 2, no auto-mitigate | Same |
| `alert-<prefix>-lock-removed` | Activity log on the SOAR resource group | Any succeeded `Microsoft.Authorization/locks/delete` operation | Same |
| SOAR: automation attempted an action on a protected target | `SoarAudit_CL`, `ErrorCode == "protected"` | 15 minutes, High | Sentinel incident |
| SOAR: runaway automation | `SoarAudit_CL`, more than 5 `disable-user` and `isolate-device`, together, in the last hour | 15 minutes, High | Sentinel incident |
| SOAR: automated action failed | `SoarAudit_CL`, `Result == "Failed"` | 1 hour, Medium | Sentinel incident |
| SOAR: break-glass account sign-in | Sign-in logs | 5 minutes, High | Incident, label, priority card |
| SOAR: privileged role assigned outside PIM | Audit logs, initiator not `MS-PIM` | 15 minutes, High | Incident, label, priority card |
| SOAR: risky OAuth app consent | Audit logs, high-risk scopes | 15 minutes, Medium | Incident, label, `respond-oauth-consent` |

Diagnostic setting `soar-to-sentinel` sends `allLogs` or `audit` and `AllMetrics` from the Function app, the Logic App, Key Vault, every storage service, the NSGs and (strict) the firewall to the client's Sentinel workspace. VNet flow logs and the subscription activity log are left to the client's landing zone.

The weekly report (`WeeklyReportService`) is skipped when the mode is Off or `weeklyReport` is off. It queries the last 7 days of `SoarAudit_CL` (actions, approvals, timeouts, denials, failures, protected-target refusals, DryRun counts, cards that couldn't be posted), `SecurityIncident` (by severity, and mean minutes from creation to the first successful action) and `SentinelHealth` (data connectors and automation rules whose latest report is a failure), posts the card through `post-card`, and emails it when `Report:EmailTo` is set. A failed query becomes a note on the card rather than failing the report.

## 16. Configuration flow

![Configuration flow](architecture/img/14-config-flow.png)

Each client has one file, `clients/<client>/soar.config.json`, the only file to edit for a new client, validated by `schemas/soar.config.schema.json` and `Test-ClientConfig.ps1` in CI. It holds IDs and switches, never secrets. Required keys: `client`, `tenantId`, `mode`, `protectedIdentities`, `approvals`, `network`, `deployment`. Others: `actions`, `allowlist`, `businessHours`, `callers`, `enrichment`, `fanOut`, `indicators`, `licences`, `noiseReduction`, `phishing`, `pilot`, `playbooks`, `protectedDevices`, `quickWins`, `report`.

1. `params.<env>.bicepparam` loads the file with `loadJsonContent` for the infrastructure choices: client name, network tier and address space, quick wins (which decide app role grants, automation and analytics rules), and every client-specific ID in `deployment` (workspace, responder app, Teams team and channels, break-glass accounts, deploy principal). The bicepparam files themselves are never edited. `Test-ClientConfig.ps1` refuses a config that still holds a template value.
2. `ConvertTo-AppSettings.ps1` flattens everything else (not `client`, `network`, `deployment` or `playbooks`) into `Soar__*` app settings (`__` for nesting, `__0` for arrays), skips empty values so code defaults apply, and refuses any value that looks like a secret.
3. `infra/main.bicep` merges `union(defaults, soar settings, infra settings)`, so values only infra knows (tenant, identity client ID, Sentinel workspace ID and `AllowedWorkspaceResourceId`, DCE and DCR, table endpoint, the Logic App's client ID at `AllowedAppIds__100` and optional smoke test ID at `101`, Key Vault references) always win.
4. At runtime `SoarOptions` binds `Soar` and `ClientOptions` binds `Soar:Clients`. A missing mode means `DryRun`; a missing quick win means on; `Soar__Actions__<Name>__Enabled=false` switches one action off. `Set-KillSwitch.ps1` changes the mode without a deployment.

New clients start in `DryRun`.

## 17. Local development harness

![Local harness](architecture/img/15-local-harness.png)

`src/Soar.AppHost` is an Aspire 17 AppHost for local development only. It starts Azurite in Docker for the Durable task hub, the responder on the Functions host (Core Tools 4.16 or later) with offline clients and placeholder IDs, and `tools/replay`, which posts a fixture from `tests/fixtures/incidents` to the responder. With `SOAR_ASPIRE_HOSTED=true` the responder sends OpenTelemetry to the Aspire dashboard; in Azure that flag is never set and `AddServiceDefaults` does nothing. No Graph, Defender or Azure call is made: every client is an offline stub that logs `OFFLINE`.

The AppHost throws in publish mode, so it can't produce a deployment manifest. `tests/Soar.AppHost.Tests` boots it and checks that a replayed incident reaches `Completed` in the Durable instances table. How to run it: [development.md](development.md#run-with-aspire).

## 18. Phishing starter sample

![Phishing starter resources](architecture/img/17-starter-resources.png)

`samples/phishing-starter` is a standalone teaching sample, not part of the kit's deployment. When Defender for Office 365 raises a phishing incident:

1. A Consumption Logic App emails one approver.
2. On Approve, it calls a single HTTP function. The function soft deletes the messages through Graph `analyzedEmails/remediate`, starting in DryRun.
3. The Logic App comments the result on the incident.

It deploys from its own `infra/main.bicep` into the workspace's resource group, with two user-assigned identities and Easy Auth. The function identity has one Graph application permission and the Logic App identity has Microsoft Sentinel Responder.

![Phishing starter flow](architecture/img/18-starter-flow.png)

Its design document, [samples/phishing-starter/DESIGN.md](../samples/phishing-starter/DESIGN.md), has the resources, the run step by step, the function contract, the security model, local run and deploy steps, and how each part maps to the kit. CI builds it, runs its tests and lints its Bicep.

## 19. JSON playbooks and GitOps

How to use them: [playbooks.md](playbooks.md) and [gitops.md](gitops.md). This section is how they work.

**From Git to the responder.** The `soar` tool, from the release the client runs, checks the client's playbooks and builds one bundle. The client's own runner uploads it to `soar-content/playbooks.json` as `gh-deploy-<client>`. The responder (`BlobPlaybookSource`) makes a conditional request at most once a minute, over the private endpoint, and swaps in a new bundle without a restart.

| If | The responder |
|---|---|
| Storage is down, or the bundle is broken, too big or for another tenant | Keeps the last good playbooks and logs an error, which raises an alert |
| It has just started and has no copy | Returns 503, so the Logic App tries again. It never treats "can't read" as "no playbooks" |
| One playbook in the bundle can't be read, or uses something this release doesn't have | Leaves that one out and raises an alert. The rest run |
| There's no bundle | Runs no JSON playbooks |

**From incident to action.** The `respond-playbooks` workflow posts every new incident, and every incident that gains an alert, to `/api/incidents/respond-playbooks`. The responder starts one orchestration for each playbook whose trigger matches, with the same instance ID rule as the built-in playbooks, so a retry can't run one twice. A JSON playbook can't be started by name, only by its trigger. From there `PlaybookPlanner` returns the same `ResponsePlan` as the decision engine, and sections 11 and 12 apply unchanged.

**What keeps it safe:**

- `PlaybookReader` refuses anything it doesn't recognise, including duplicate settings, so a mistyped or newer condition can't be dropped and leave its step unconditional.
- Conditions have three answers: yes, no and unknown. A fact that couldn't be looked up is unknown, and unknown never counts as yes, even inside a `not`.
- `PlaybookPlanner` sends to approval anything the built-in playbooks would, whatever the JSON says. `ResponseActionBase` then checks approval again.
- A playbook's mode is carried on every step and applied inside the action, so it holds even if the client's mode is looser.
- Incidents from the kit's own audit rules are labelled `soar-audit` by an order 1 automation rule, and JSON playbooks skip them. The rules also start their description with `#DONT_CORR#`, so Defender keeps their alerts apart from real incidents. Without that, a playbook refused on a protected account would raise an incident with that account on it, run again, and loop.
- KQL lookups get incident values as base64 literals, never as text in the query. Only a single read-only query is allowed (only `let` statements may precede a semicolon; dot management commands and `set`/`alias`/`declare`/`restrict` control statements are refused even after comments); comments are stripped and closed strings masked before scanning; anything reaching outside the tenant (`externaldata`, `http_request`, `cluster()`, `workspace()` and similar) and non-allowlisted `evaluate` plugins are refused; results are capped at 50 rows and 30 days.

**One vocabulary.** `PlaybookActions` and `PlaybookFacts` list everything a playbook can use. The JSON schema, `playbooks/catalog.json` (read by the permission scripts) and the builder page's data are generated from them, and CI fails if they're out of date.

**GitOps decides by comparing states.** `Get-GitOpsPlan.ps1` compares what `HEAD` says an environment should run with what the commit of its last successful GitHub deployment said. Nothing is written back to the repository, planning needs no Azure access, and running it again is always safe.
