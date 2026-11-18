# Architecture: components, permissions and security boundaries

This is the reference for what the Sentinel SOAR kit deploys into a client tenant, which identity can do what, and where the trust boundaries sit. It describes the code and Bicep as built in `main` (Nov 2026). `DESIGN.md` has the reasoning and history behind each choice; this document only states the result.

The diagrams use the official Azure icon set and are generated from `docs/architecture/render.py`. Regenerate them after changing `infra/`:

```sh
brew install graphviz                                    # once
uv run --with diagrams python docs/architecture/render.py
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
| Thin triggers | Logic App Standard `la-soar-<client>-<hash>` on WS1 (`asp-la-soar-<client>`), system-assigned identity | 7 Sentinel-triggered workflows (`notify`, `respond-user`, `respond-device`, `respond-email`, `respond-ioc`, `respond-inbox-rule`, `respond-oauth-consent`) and 2 helpers (`approval`, `post-card`) | Inbound: public endpoint restricted to the `AzureSentinel` service tag (optionally `AzureConnectors`), plus a private endpoint; outbound: VNet integration; FTP and basic publishing off; secure inputs and outputs on approval actions |
| API connections | `azuresentinel`, `teams`, `office365` managed connections with access policies for the Logic App identity | Sentinel trigger, Teams cards, optional email | Sentinel connection authenticates with the Logic App identity; Teams and Office 365 are authorised once by `svc-soar-teams` |
| Function storage | `stsoarfn<client><hash>` | Durable Functions state, Flex deployment package, idempotency table | Shared key access off (identity only); public access off; private endpoints for blob, queue, table and file |
| Logic App storage | `stsoarla<client><hash>` | Workflow runtime and content share | Public access off; private endpoints. Shared key stays on because the Workflow Service Plan can't run without it (policy exemption, DESIGN V3) |
| Key Vault | `kv-soar-<client><hash>` | The two workflow trigger URLs (`approval-workflow-url`, `post-card-workflow-url`), read through Key Vault references | RBAC mode, soft delete, purge protection, public access off, private endpoint |
| Telemetry | Application Insights `appi-soar-<client>` into Log Analytics `law-soar-telemetry` | Traces, exceptions, metrics | Local auth off (Entra only), ingestion and query through AMPLS |
| Private link scope | `ampls-soar-<client>` | Private path to App Insights, the audit DCE and the client's Sentinel workspace | Private endpoint in `snet-private-endpoints` |
| Audit ingestion | DCE `dce-soar-audit-<client>`, DCR `dcr-soar-audit-<client>` | Logs Ingestion API into `SoarAudit_CL` | The responder needs Monitoring Metrics Publisher on the DCR |
| Network | VNet `vnet-soar-<client>`, NSGs, NAT gateway `ng-soar-<client>` (standard) or Azure Firewall Basic `afw-soar-<client>` with route table (strict), 10 private DNS zones | Section 3 | |
| Deploy runner | VM `vm-soar-runner-<client>` (Ubuntu, B2s) | Runs `deploy-client.yml` inside the VNet | No public IP; SSH keys only; inbound from the VNet only; labels `soar-deploy,<client>`, no default labels |
| Platform controls | Azure Policy assignments, `CanNotDelete` locks, diagnostic settings, Defender for Storage, metric and log alerts | Section 8 | Built-in policy definitions, deny where available |

### 2.2 In the client's Sentinel workspace

| Component | Purpose |
|---|---|
| Automation rules (Bicep `sentinelAutomationRules.bicep`) | Order 1: label rules for break-glass, privileged role and OAuth consent incidents. Order 2: `notify` on every new incident. Orders 10 and 20: severity triage. Orders 50 to 55: run the `respond-*` workflows. |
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
| Intake (`Triggers/IncidentHttpTrigger`, `Intake/`) | Validates the caller's claims, parses the incident, starts one orchestration per incident and playbook type (instance ID = incident ARM ID + type) |
| Orchestration (`Orchestrations/IncidentOrchestrator`, `Core/Workflow`) | Enrich, decide, request approval, wait (30 minutes for High, 4 hours otherwise), run steps, write back |
| Enrichment (`Core/Enrichment`) | Graph user, groups and roles; risky user (P2); Defender machine; TI matches from `ThreatIntelIndicators`; Advanced Hunting for email, clicks and sign-ins |
| Decision engine (`Core/Decisions`) | Turns an enriched incident into planned steps, each marked Auto or Approval |
| Guards (`Core/Guards`) | Protected identity (group, protected role, UPN pattern), protected device (tag, group, list), allowlists, fan-out caps. Run inside every action, not just at planning |
| Actions (`Core/Actions`) | 13 actions: `revoke-sessions`, `disable-user`, `confirm-compromised`, `force-password-change`, `isolate-device`, `run-av-scan`, `collect-package`, `block-indicator`, `soft-delete-email`, `delete-inbox-rule`, `revoke-oauth-grant`, `close-incident`, `notify-teams` |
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

Tier `none` (public Function restricted to the `LogicApps` tag and the Logic App's outbound IPs) exists for test and demo tenants only. It's never offered to clients.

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

The source of truth is `scripts/SoarPermissionMap.psd1`. A client admin grants these with `Grant-AppRoles.ps1` through PIM; the pipeline only checks them read-only with `Test-AppRoles.ps1` and fails on drift. Roles for a quick win are only granted when the client's config enables it.

| API | Role | Granted when | Used for |
|---|---|---|---|
| Graph | `User.Read.All` | Always | User lookup, `transitiveMemberOf` |
| Graph | `GroupMember.Read.All` | Always | Protected-identity and approver group checks |
| Graph | `RoleManagement.Read.Directory` | Always | Active and eligible directory roles (protected role guard) |
| Graph | `ThreatHunting.Read.All` | Always | Advanced Hunting (`security/runHuntingQuery`) |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Always | IOC block and unblock |
| Graph | `SecurityAnalyzedMessage.ReadWrite.All` | `phishing` | Email remediation (soft delete) |
| Graph | `User.RevokeSessions.All` | `phishing`, `riskySignIn` | Revoke sign-in sessions |
| Graph | `IdentityRiskyUser.ReadWrite.All` | `phishing`, `riskySignIn` | Confirm compromised (needs Entra ID P2) |
| Graph | `User.EnableDisableAccount.All` | `riskySignIn` | Disable account. Can't disable privileged admins, a platform limit under the kit's own guard |
| Graph | `User-PasswordProfile.ReadWrite.All` | `phishing` and `forcePasswordChangeWithoutRiskPolicy` | Force password change at next sign-in (off by default) |
| Graph | `IdentityRiskyUser.Read.All` (satisfied by ReadWrite) | `enrichmentComment` | User risk in the comment |
| Graph | `MailboxSettings.ReadWrite` | `inboxRules` | Delete a suspicious inbox rule |
| Graph | `DelegatedPermissionGrant.ReadWrite.All` | `riskyOAuthConsent` | Revoke a per-user OAuth grant |
| Graph | `Application.Read.All` | `riskyOAuthConsent` | App, publisher and scope details on the card |
| WindowsDefenderATP | `Machine.Read.All` | `enrichmentComment`, `deviceMalware` | Machine lookup, tags (protected-device guard) |
| WindowsDefenderATP | `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution` | `deviceMalware` | Device response actions |

Not granted on purpose: `Directory.ReadWrite.All`, `User.ReadWrite.All`, `Mail.Send`, `Mail.ReadWrite`, any `RoleManagement.ReadWrite.*`, `AppRoleAssignment.ReadWrite.All`, `Machine.ReadWrite.All`.

### 4.3 Deploy and human access

![Deploy and human access](architecture/img/04-deploy-and-admin-identities.png)

| Identity | Scope | Rights | Can't |
|---|---|---|---|
| `gh-deploy-<client>` (GitHub OIDC, no secret) | `rg-soar-<env>` | Contributor; Role Based Access Control Administrator, conditioned to the roles in 4.1 (condition syntax to verify, DESIGN 8); Resource Policy Contributor; Locks Contributor | Reach any other client's subscription or tenant |
| | Sentinel workspace | Microsoft Sentinel Contributor; Log Analytics Contributor (custom table, rules) | |
| | SOAR Key Vault | SOAR Key Vault Secret Writer (`setSecret` only) | Read any secret |
| | Entra | Graph `Application.Read.All` (drift check); `Responder.Invoke` (smoke test, only posts while the client is in DryRun or Off) | Grant any app role; call Graph or Defender response APIs |
| Client admin | Entra, through PIM | Runs the onboarding scripts and `Grant-AppRoles.ps1` (`AppRoleAssignment.ReadWrite.All`, held only while active) | Standing access |
| MSP engineers | `rg-soar-<env>` through Azure Lighthouse | Eligible (PIM): Microsoft Sentinel Contributor, Logic App Contributor; deploy group: Contributor, and User Access Administrator limited to assigning Sentinel Responder and Sentinel Automation Contributor to managed identities. Permanent: Reader | Owner (Lighthouse can't delegate it); Entra, Graph consent or the Defender portal (Lighthouse doesn't cover them) |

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
| T2 | Pipeline to Azure | B2 to B4/B5 | GitHub OIDC federated credential on `gh-deploy-<client>` (scope its subject to the client's GitHub environment) | Environment reviewers; job only runs on the client's own runner (`[soar-deploy, <client>]`); RBAC in 4.3 |
| T3 | Sentinel to Logic App trigger | B3 to B5 | Workflow SAS signature in the callback URL | `AzureSentinel` service tag access restriction; Logic App passes the payload on unchanged and does no logic |
| T4 | Logic App to responder | inside B5 | Managed identity token, audience `api://soar-responder-<client>` | Easy Auth: tenant, allowed client app (Logic App client ID), allowed principal (its object ID). Code (`CallerAuthorizer`) re-checks `tid`, `appid`/`azp` and the `Responder.Invoke` role claim. Payload validated (UPN, GUID, machine ID, IP, hash formats) |
| T5 | Responder to Microsoft APIs | B5 to B3 | Managed identity tokens per resource | App roles in 4.2; egress allowlist (strict) |
| T6 | Logic App to Teams and email | B5 to B3 | `svc-soar-teams` connection | Posts only to the configured team and channel IDs; approvals card is the only interactive element |
| T7 | Responder to Entra | B5 to B4 | Managed identity | Read-only checks: approver group, protected group, directory roles. Done live on every action, never trusted from the card |
| T8 | Admin grants | B4 | Client admin through PIM | One-off `Grant-AppRoles.ps1`; pipeline only reads |

### 5.3 What incident data is trusted

Nothing in an incident payload is trusted. Entity values are format-validated before use (`Core/Validation/EntityValidator`), KQL is parameterised, card text is length-limited and stripped of control characters, and the only link taken from the payload (the incident URL) must pass a URL check before it goes on a card. A crafted alert can at most cause the responder to propose an action on an entity named in it; the guards and approval still apply.

## 6. Incident and approval flow

![Incident and approval flow](architecture/img/06-incident-flow.png)

1. Automation rule runs a `respond-*` workflow (or `notify` for every new incident).
2. The workflow POSTs to `/api/incidents/{playbookType}` with its managed identity and fails its run if the responder doesn't return 202, so failures show in Sentinel and the Logic App run-failure alert.
3. The responder starts (or dedupes) the orchestration, enriches and plans.
4. Approval-gated steps: the responder calls the `approval` workflow with the card and the orchestration instance ID. The URL comes from Key Vault; the workflow builds the callback URL itself from its own app settings.
5. The card is posted to the SOC channel and the workflow waits.
6. An approver responds.
7. The workflow POSTs the decision to `/api/approvals/{instanceId}` with its managed identity (same T4 checks). The responder accepts it only for a running instance.
8. The responder re-validates the approver (UPN resolves, account enabled, member of `SOAR-Approvers`, not a target of the card). A response from anyone else re-posts the card for the remaining time, up to 3 rounds. Each action then re-checks the kill switch mode, the guards and its idempotency key before calling Graph or Defender.
9. Comment and tags on the incident (`soar-actioned`, `soar-approved-by:<upn>`, `soar-skipped:<reason>`, `soar-failed`), and an audit row per step, including steps that timed out or never ran.

Timeouts: 30 minutes for High, 4 hours otherwise. A timeout takes no action.

## 7. Deployment path

![Deployment path](architecture/img/07-deployment.png)

`deploy-client.yml`, dispatched with a client and a release tag:

1. Runs on that client's runner inside its VNet, in the `<client>-pilot` or `<client>-prod` GitHub environment (required reviewers).
2. Signs in as `gh-deploy-<client>` through OIDC. Nothing is stored on the runner between jobs.
3. Bicep pass 1 without automation rules (Sentinel checks that a rule's playbook exists).
4. Publishes the Function package to the Flex publish endpoint over the private SCM path.
5. Zip deploys the Logic App workflows.
6. Bicep pass 2 with the automation rules.
7. Writes the two workflow trigger URLs to Key Vault (set-only role), refreshes Key Vault references and restarts.
8. `Test-AppRoles.ps1` fails the run if app role grants drift from the release.
9. Smoke test, only if the client is in DryRun or Off.

Release assets come from a tag on `main` and include `SHA256SUMS`. Infra, scripts and schemas are checked out at the tag; client config comes from `main` only (deployment branch rule).

The Aspire AppHost (`src/Soar.AppHost`) is a local development harness only. It refuses publish mode and is not a deploy path; `infra/main.bicep` through this pipeline is the only way the kit reaches Azure ([development.md](development.md#run-with-aspire)).

## 8. Defence in depth: the controls that limit a mistake

| Layer | Control | Where |
|---|---|---|
| Kill switch | `Soar__Mode` = `Enforce`, `ApprovalOnly`, `DryRun` (default if missing) or `Off`, re-read on every action; per-action `Enabled` switches; disable automation rules; disable the Logic App | `SoarOptions`, `Set-KillSwitch.ps1`, runbook |
| Protected identities | Group `SOAR-Protected-Identities`, 12 default protected directory roles plus any configured (active or eligible), UPN patterns. Checked inside every action; a failed lookup refuses the action (`guard-error`) | `Core/Guards` |
| Protected devices | MDE tag `soar-no-isolate`, protected device groups, named list | `Core/Guards` |
| Fan-out caps | 5 users, 10 devices, 20 indicators per incident; above that, approval is forced | `DecisionEngine` |
| Approval | Named approver in `SOAR-Approvers`, no self-approval, re-validated in code | `Core/Approvals` |
| Idempotency | `sha256(incident + action + target)` in Table Storage; one orchestration per incident and type; pending Defender actions checked first | `ResponseActionBase`, Durable instance IDs |
| Least privilege | Per-quick-win app roles; separate deploy and runtime identities; set-only vault role | Section 4 |
| Audit | `SoarAudit_CL` (one row per step), App Insights with correlation IDs, Entra audit log and Defender action centre as independent records | Section 2.2 |
| Detection on the kit itself | Analytics rules: action on a protected target, runaway automation, failed actions. Metric alerts: Logic App run failures, Function exceptions; log alert: zero invocations | `sentinelAnalyticsRules.bicep`, `monitoringAlerts.bicep` |
| Platform | Azure Policy (public access off, TLS, shared key off, Key Vault RBAC and purge protection, allowed locations), `CanNotDelete` locks, diagnostic settings to Sentinel, Defender for Storage, optional Defender for Cloud plans | `policy.bicep`, `locks.bicep`, `diagnostics.bicep` |

## 9. Residual risks and open items

| Item | Why it remains | Mitigation |
|---|---|---|
| Logic App has a public endpoint | Sentinel calls the trigger from Microsoft's service, not the client VNet | Service tag restriction, SAS signature, no logic in the workflow, responder still requires its own token |
| `AzureSentinel` and `AzureConnectors` tags are shared by every Azure customer | Platform limitation | The SAS signature and the responder's Entra checks are the real control; the tag only narrows noise |
| Logic App storage keeps shared key access | Workflow Service Plan requirement | Private endpoints, public access off, policy exemption scoped to that one account |
| Standard tier egress allows 443 to `Internet` | NSGs can't filter by FQDN; no confirmed service tag for the Defender API | Choose strict where the client needs FQDN control |
| `svc-soar-teams` is a user account | The Teams connector needs a licensed user | No admin roles, protected group, channel membership only; consider Conditional Access for it |
| Managed identities can't be targeted by Conditional Access | Microsoft platform limit | No public inbound path, egress control, least privilege, guards, kill switch, quarterly access reviews |
| `MailboxSettings.ReadWrite` is tenant-wide | Graph has no narrower app role for rule deletion | Only granted with `inboxRules`; scope with Exchange RBAC for Applications where possible (to verify) |
| Not yet proven against a tenant with Defender licences | The dev tenant has none | `docs/dev-testing.md` lists what was proved and DESIGN section 19 what's left |
