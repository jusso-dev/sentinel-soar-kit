# Threat model and security controls

What could go wrong with the Sentinel SOAR kit, who might cause it, and what stops them. This is the single place for how the kit is secured. It builds on [architecture.md](architecture.md) sections 3 to 9 (components, network, identities, trust boundaries) and refers to those rather than repeating them. Written against `main` in Dec 2026.

Method: STRIDE per data flow, on the trust boundaries B1 to B5 and crossings T1 to T8 from [architecture.md section 5](architecture.md#5-trust-boundaries). Each threat has an ID (`TM-nn`) used in the diagrams, the tables and the residual risk list.

Diagrams are generated with the others: `uv run --with diagrams python -I docs/architecture/render.py`.

Contents:

1. [What we protect](#1-what-we-protect)
2. [Who we defend against](#2-who-we-defend-against)
3. [Data flows and trust boundaries](#3-data-flows-and-trust-boundaries)
4. [Threats and controls](#4-threats-and-controls)
5. [Attack paths](#5-attack-paths)
6. [Blast radius by identity](#6-blast-radius-by-identity)
7. [How we secure it, layer by layer](#7-how-we-secure-it-layer-by-layer)
8. [Residual risks and recommended hardening](#8-residual-risks-and-recommended-hardening)
9. [Keeping this model current](#9-keeping-this-model-current)

---

## 1. What we protect

| Asset | Why it matters | Where it lives |
|---|---|---|
| The power to act on the tenant | The kit can revoke sessions, disable users, isolate devices, block indicators, delete email, delete inbox rules and revoke OAuth grants. Misused, it is a denial-of-service tool against the client's own staff | `id-soar-responder` app roles (architecture 4.2) |
| Protected identities and devices | Break-glass and admin accounts, domain controllers. Locking them out turns an incident into an outage | `SOAR-Protected-Identities`, protected roles, MDE tags |
| Approval integrity | An approval is the only thing between a planned high-impact action and its execution | `SOAR-Approvers`, `ApprovalValidator` |
| Workflow trigger URLs | SAS-signed; anyone holding one can post a card to the SOC channel | Key Vault `kv-soar` |
| Incident data | User names, IPs, message IDs, device names | Durable state, Logic App run history, `SoarAudit_CL` |
| The audit trail | Proves what the kit did, on whose approval | `SoarAudit_CL`, App Insights, Entra audit log, Defender action centre |
| The deployment path | Whoever controls it controls everything above | GitHub repo, environments, runner, `gh-deploy-<client>` |
| Client separation | One client's deployment must never reach another's | Per-client subscription, tenant, VNet, runner, identity |

## 2. Who we defend against

| Actor | Capability | Typical goal |
|---|---|---|
| External attacker | Sends email, registers OAuth apps, signs in with stolen passwords, scans the internet | Make the kit act on the wrong target (lock out the CEO, isolate a domain controller), or hide their own activity |
| Attacker who already holds a user account in the tenant | Can raise alerts, post in Teams channels they belong to | Approve or block containment of their own account |
| Malicious or careless SOC user | Member of the SOC channel, maybe of `SOAR-Approvers` | Approve an action they shouldn't, or approve on their own account |
| Malicious or careless repo contributor | Can open pull requests, maybe push branches | Change a client config, pipeline or code to widen access |
| Compromised MSP engineer | Eligible Lighthouse roles in the client's SOAR resource group | Change the deployment, read data |
| Compromised Microsoft-side dependency | Out of scope to defend against fully. Accepted platform dependency (B3) | |

Out of scope: a compromised Global Administrator in the client tenant (they can do anything the kit can and more), and Microsoft platform compromise.

## 3. Data flows and trust boundaries

![Threat model data flow diagram](architecture/img/19-threat-model-dfd.png)

Red edges cross the internet or a Microsoft multi-tenant service; green stay inside the client's SOAR VNet; blue dashed carry a token. Boundaries B1 to B5 and the controls on each are in [architecture.md 5.1](architecture.md#51-boundaries).

The one public inbound path is the Logic App trigger (Sentinel calls it from Microsoft's service). Everything that acts, the responder, is reachable only from inside the VNet with an Entra token. That is how tiers `standard` and `strict` work, and what this document describes. Tier `none` has public endpoints with only sign-in in front; it's for test tenants, and the config check refuses it unless the config says that's what this is. The core of the design: **untrusted input can reach the kit, but only an authenticated, re-validated, guarded request can make it act.**

## 4. Threats and controls

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege. Status: *Mitigated* (controls in code or Bicep, tested), *Partly* (controls in place, a gap listed in section 8), *Accepted* (platform limit, documented).

### 4.1 Incident intake

| ID | STRIDE | Threat | Controls | Where | Status |
|---|---|---|---|---|---|
| TM-01 | T, E | Attacker crafts an alert (email subject, OAuth app name, inbox rule) whose entity values make the kit act on the wrong user or device, inject KQL, or inject card content | Entity values format-validated (UPN, GUID, machine ID, IP, hash, URL) and dropped if invalid; KQL built with `let` bindings, never concatenation; card text stripped of control characters, `{{` broken, length-capped, and only placed in `TextRun`s; only `https` Microsoft portal links on cards; guards re-run inside every action; Approval for every high-impact action | `EntityValidator`, `Kql`, `CardText`, `Core/Guards` | Mitigated |
| TM-02 | S, D | Attacker calls the Logic App trigger directly, or replays a captured trigger | Trigger needs its SAS signature; Logic App access restricted to the `AzureSentinel` service tag (and `AzureConnectors`, if `allowAzureConnectorsTag` is switched on for Teams' answers); the workflow does no logic and only forwards; the responder re-authenticates the Logic App's own token (TM-03), so a forged trigger only reaches the same checks as a real one | `logicAppStandard.bicep`, workflow `respond-*` | Partly (service tag is shared by every Azure customer, see R1) |
| TM-03 | S, E | Something other than the Logic App calls the responder | Public network access off; private endpoint only; Easy Auth requires a token for `api://soar-responder-<client>`, tenant, allowed client app and allowed principal; triggers reject duplicate `X-MS-CLIENT-PRINCIPAL` headers and `CallerAuthorizer` re-checks `tid`, `appid`/`azp` and the `Responder.Invoke` role in code before reading the request body; `IncidentIntake` restricts `IncidentArmId` to `Soar__Callers__AllowedWorkspaceResourceId` (set from `sentinelWorkspaceResourceId`); unauthenticated local bypass works only when the host environment is Development | `functionApp.bicep`, `main.bicep`, `CallerAuthorizer`, `IncidentIntake` | Mitigated |
| TM-12 | D | Oversized or malformed payloads, or the same incident posted many times | 4 MiB intake limit and 64 KiB approval limit enforced on UTF-8 bytes even on chunked streams without `Content-Length`, plus 2 MiB streaming cap on playbook blobs and local playbook files; `SentinelIncidentParser` caps `relatedEntities` and `alerts` at 500 and `AlertEntityScope` caps parsed alert entity values at 10,000; parse failures return 400; one orchestration per incident, playbook and set of alerts (deterministic instance ID, alert ledger); always 202 on a duplicate, so retries don't fail; Flex scale cap (`functionMaximumInstanceCount`, default 10) | `IncidentHttpTrigger`, `ApprovalCallbackTrigger`, `BlobPlaybookSource`, `FolderPlaybookSource`, `SentinelIncidentParser`, `AlertEntityScope`, `DurableOrchestrationGateway` | Mitigated |

### 4.2 Approval

| ID | STRIDE | Threat | Controls | Where | Status |
|---|---|---|---|---|---|
| TM-04 | T, I | Card content tampered with, or card exposes data to the wrong audience | Card built by the responder from validated data; posted only to the configured team and channel IDs; approval workflow uses secure inputs and outputs so card and response aren't in run history | `SoarCards`, `approval/workflow.json` | Mitigated |
| TM-05 | S, E | Someone approves who shouldn't: non-approver, a target approving their own disable, or a forged decision | The card is not trusted. `ApprovalValidator` re-checks in Entra, live: UPN resolves, account enabled, member of `SOAR-Approvers`, not a target of the card (including OAuth grant subjects). Fails closed if the group isn't configured or Graph errors. A non-approver, self-approver, or failed Graph check re-posts the card (up to 3 rounds), so they can't cancel containment either; plans over 20 steps split into sequential cards, an answer counts only for the card it was given on, and failed card posts release their `asked-` lease. Decisions only reach the orchestration through the authenticated `/api/approvals` route (Durable's management API isn't exposed) | `ApprovalValidator`, `IncidentWorkflow`, `WorkflowServices`, `ApprovalCallbackTrigger` | Mitigated |
| TM-13 | D | Approval never arrives (Teams connector broken, nobody answers) | Timeout (30 min High, 4 h otherwise) takes **no action** and tags `soar-skipped:timed-out`; a card Teams didn't take ends the wait at once; Logic App run failure alert | `IncidentWorkflow`, `monitoringAlerts.bicep` | Mitigated (fails safe) |

### 4.3 Acting on the tenant

| ID | STRIDE | Threat | Controls | Where | Status |
|---|---|---|---|---|---|
| TM-06 | E | Automation acts on a break-glass account, admin or critical device | Protected identity guard (group, 12 protected directory roles and the Entra Connect sync account, active or eligible, held directly or through a group, UPN patterns) and protected device guard (tag, group, list) run inside every action. Fail closed: missing config is `misconfigured`, a lookup error is `guard-error`, both refuse. A hit raises a High Sentinel incident | `ProtectedIdentityGuard`, `ProtectedDeviceGuard`, `sentinelAnalyticsRules.bicep` | Mitigated |
| TM-07 | E | Compromised responder identity, or a logic bug, acts at scale | App roles granted per enabled quick win only; dangerous roles never granted (`Directory.ReadWrite.All`, `Mail.Send`, any `RoleManagement.ReadWrite.*`); fan-out caps (5 users, 10 devices, 20 indicators) force approval; idempotency key per incident, action and target; kill switch re-read on every action; runaway-automation detection; new clients start in `DryRun` | `SoarPermissionMap.psd1`, `DecisionEngine`, `ResponseActionBase` | Partly (managed identities can't be covered by Conditional Access, see R4) |
| TM-14 | T | A retried POST repeats an isolation or disable | POSTs that change something are never retried on 5xx or timeout, only on 429 or when the call was never sent; if the answer to a disable or a device action got lost, the kit looks for its own work instead of trying again; idempotency record and a 10-minute lease while it runs (always released in `finally` with `CancellationToken.None` so failures or cancellations don't strand the lease); pending Defender action checked first | `RetryPolicy`, `ResponseActionBase`, `TableLeases` | Mitigated |
| TM-15 | I | Paginated API response redirects the token to another host | `JsonApiClient` refuses an `@odata.nextLink` with a different scheme, host, or port (and PowerShell scripts refuse Graph/ARM next links outside Microsoft endpoints); path segments are URI-escaped | `JsonApiClient`, `SoarCommon.ps1`, `Set-KillSwitch.ps1` | Mitigated |

### 4.4 Secrets, state and audit

| ID | STRIDE | Threat | Controls | Where | Status |
|---|---|---|---|---|---|
| TM-08 | I | Workflow URLs, incident data or state read by someone outside the kit | The two SAS URLs are the only secrets and live in Key Vault (RBAC, purge protection, private endpoint, public access off); the pipeline's role is set-only, it can't read them; responder reads through Key Vault references. Function storage has shared key off and private endpoints. App Insights local auth off. Function app and Logic App both lock CORS to empty `allowedOrigins`. `approval` and `post-card` workflow actions hide inputs and outputs in run history. `ConvertTo-AppSettings.ps1` refuses anything in config that looks like a secret | `keyVault.bicep`, `storage.bicep`, `functionApp.bicep`, `logicAppStandard.bicep`, `secretWriterRole.bicep`, `workflows/*/workflow.json`, `ConvertTo-AppSettings.ps1` | Partly (Logic App storage keeps shared key, see R3) |
| TM-09 | R | An action can't be traced to an approver, or the trail is altered | One `SoarAudit_CL` row per planned step, including skipped and failed steps, with approver, correlation ID and Git SHA; tags on the incident; App Insights traces with the same correlation ID; Entra audit log and Defender action centre as independent records the kit can't write to; diagnostic settings to Sentinel | `Audit`, `LogsIngestionAuditSink`, `diagnostics.bicep` | Mitigated |

### 4.5 Deployment and supply chain

| ID | STRIDE | Threat | Controls | Where | Status |
|---|---|---|---|---|---|
| TM-10 | T, E | A branch or pull request changes a client config, pipeline or code to widen access | Client config must pass the schema and the placeholder check; environments allow `main` only and need reviewers; CI runs on a runner with no Azure access and never on a client runner; workflow permissions default to `contents: read` | `ci.yml`, `deploy-client.yml`, GitHub environments | Partly (no CODEOWNERS or branch protection in the repo itself, see R6) |
| TM-11 | S, E | Stolen pipeline credential, or one client's job reaching another | GitHub OIDC, no stored secret; federated credential subject set to the client's GitHub environment (`repo:<org>/<repo>:environment:<client>-prod`, set by hand at onboarding); job runs only on `[soar-deploy, <client>, <environment>]`, inside that environment's VNet; runner has no public IP and keeps no Azure state between jobs; deploy identity can't read secrets or grant Graph roles | `deploy-client.yml`, `runner.bicep` | Mitigated |
| TM-16 | T | Tampered release or action | Infra, scripts and schemas taken from the release tag; release assets checked against `SHA256SUMS`; actions pinned by commit SHA and updated by Dependabot pull requests | `release.yml`, `deploy-client.yml`, `dependabot.yml` | Partly (no signed provenance, see R7) |
| TM-17 | E | App role grants drift (someone adds a role by hand) | `Test-AppRoles.ps1` fails the deployment on a missing role, and with `APP_ROLES_STRICT` on an extra one; only a client admin through PIM can grant | `Test-AppRoles.ps1`, `Grant-AppRoles.ps1` | Mitigated |
| TM-19 | T, E | Someone changes a JSON playbook to act more widely, or to do nothing | Only merged changes on `main` are published; the pull request comment says in plain English what changed, which clients it's live for and which actions became automatic; tests run on every change; the JSON can't loosen approval, guards, caps or the client's mode; each incident comment names the Git commit | `review.yml`, `sync-playbooks.yml`, `PlaybookPlanner`, `ResponseActionBase` | Partly (depends on branch protection, see R6) |
| TM-20 | T | The playbook bundle in storage is changed or swapped for another client's | Private endpoint, shared key off, only the deploy identity and the responder's own identity can write; a bundle for another tenant is refused; every playbook in it is checked again when read. A changed bundle still can't skip approval or guards | `storage.bicep`, `rbac.bicep`, `BlobPlaybookSource`, `PlaybookBundle` | Mitigated |
| TM-21 | T, I | A playbook's KQL sends data out or reads another tenant | Queries are read-only single statements (only `let` statements may precede a semicolon; control statements and management commands are refused even after comments); comments are stripped and strings masked before scanning; operators reaching outside and non-allowlisted `evaluate` plugins (including spaced hints) are refused in Studio, CI, and the responder; incident values are bound as literals; rows and time range are capped | `LookupQuery`, `studio/logic.js` | Mitigated |
| TM-22 | T | Text in a "SOAR change" issue runs commands or changes something else | Only people with access to the repository; the text reaches scripts only as an environment variable; `Set-SoarConfig.ps1` makes one of 15 known changes, checks the value and the schema, and refuses very broad ones; a person still approves the pull request | `change-request.yml`, `Read-ChangeRequest.ps1`, `Set-SoarConfig.ps1` | Mitigated |
| TM-23 | E | An automatic deployment switches the kit back on while the kill switch is on | The kill switch leaves a marker and `deploy-client.yml` stops when it's there; the kill switch button can only make things stricter | `Set-KillSwitch.ps1`, `deploy-client.yml`, `kill-switch.yml` | Mitigated |
| TM-24 | T | An automatic update puts a bad release into production | Waits a set number of days; production can follow a pilot and only takes a release that ran there; the pilot can't take over production's incidents; major versions need a person by default; environment reviewers still approve; `pause` stops it | `Get-UpdatePlan.ps1`, `release.json` | Mitigated |
| TM-18 | T | A placeholder value ships to production (all-zero group ID, `REPLACE` channel, contoso break-glass UPN) and the kit runs with a broken guard or posts nowhere | `Test-ClientConfig.ps1` refuses any client config still holding a template value, in CI and in the deploy job; the guards also fail closed on an unset group | `Test-ClientConfig.ps1`, `ProtectedIdentityGuard` | Mitigated |

## 5. Attack paths

![Attack paths and controls](architecture/img/20-threat-model-attack-paths.png)

The five ways an attacker could try to make the kit act against the tenant, and the controls each one has to pass. Every path ends at the same gate: an action runs only if every check passes at execution time, and `DryRun` or `Off` stops it regardless.

| Path | Example | What stops it |
|---|---|---|
| A1 Crafted alert | A phishing email names the CEO as recipient so the kit revokes their sessions | Validation, the protected identity guard, approval for high-impact actions |
| A2 Direct call | An attacker with a foothold in Azure posts to the responder | No public endpoint, Entra token for the exact audience, app and principal, role claim checked in code |
| A3 Approval abuse | The attacker, a member of the SOC channel, approves blocking their own containment | Live approver group check, self-approval refused, non-approver re-posts the card |
| A4 Flood | Many alerts in a burst, or added one by one, to make the kit act on many users or bury approvers in cards | Fan-out caps count the whole incident and force approval, each alert is handled once, no second card for a step on an open one, runaway detection |
| A7 Correlation (not in the diagram) | An attacker sets off an alert that Defender joins to someone else's incident, so the kit acts on them, or so a noisy known-benign rule closes a real incident | A run acts only on the entities of the alerts it matched, and asks if it can't tell which those are. A known-benign rule must match every alert. A run that saw part of an incident never closes it |
| A5 Supply chain | A pull request widens the permission map or edits a client's config | `main`-only environments with reviewers, schema and placeholder check, release-tag infra, drift check |
| A6 Playbook change (not in the diagram) | A pull request makes a JSON playbook sign out every user on every incident | Review comment flags it, tests, runs-per-hour limit, fan-out caps, guards, approval for anything disruptive |

## 6. Blast radius by identity

![Blast radius by identity](architecture/img/21-threat-model-blast-radius.png)

| Identity | If compromised, it could | It couldn't | Main limits |
|---|---|---|---|
| `id-soar-responder` | Call the response APIs it holds for the enabled quick wins | Grant itself anything, change Azure resources outside Sentinel incidents, be reached from the internet | No inbound path, guards in code, kill switch, audit, detections |
| Client admin (through PIM) | Grant any app role while active | Hold standing access | PIM with MFA, justification and time limit |
| `gh-deploy-<client>` | Redeploy or change the SOAR resource group, assign the listed roles, publish JSON playbooks (which still can't skip approval, guards or caps) | Read Key Vault secrets, grant Graph or Defender roles, reach another client | OIDC from the client's environment only, reviewers, runner in VNet; optional Conditional Access for workload identities |
| MSP engineer | Act on the SOAR resource group within eligible roles | Touch Entra, Graph consent or the Defender portal | Lighthouse scope, PIM |
| Logic App identity | Start an orchestration for any incident it posts | Act directly, read Key Vault | Responder re-validates everything; guards and approval still apply |
| `svc-soar-teams` | Post in the SOC channel | Be acted on by the kit (it's protected), approve (not an approver) | No admin roles, protected group |
| A leaked workflow SAS URL | Post a card or trigger an approval request | Approve, act, or reach the responder | Approvals are validated in the responder, not the card |

## 7. How we secure it, layer by layer

One list of every control, grouped so a reviewer can check each layer in turn.

**Identity**
- Managed identities for everything that runs; no client secrets, certificates or passwords anywhere in code, config or pipelines.
- Separate runtime (`id-soar-responder`), trigger (Logic App) and deploy (`gh-deploy-<client>`) identities, each with the least it needs.
- App roles per enabled quick win, granted by a client admin through PIM, never by the pipeline. Drift fails the deployment.
- Humans: PIM for client admins and Lighthouse eligible roles for MSP engineers. No standing access, apart from Reader and one limited role: the MSP deploy group can always assign two Sentinel roles to managed identities in the SOAR resource group, because Lighthouse doesn't allow that one to be eligible.

**Network**
- Responder, storage, Key Vault and telemetry have public access off and private endpoints.
- The Logic App is the only public inbound path, restricted to the `AzureSentinel` service tag and SAS-signed.
- Egress through a NAT gateway (standard) or Azure Firewall with an FQDN allowlist (strict).
- One VNet per client, never peered. Deploy runner inside it, no public IP.

**Application**
- Easy Auth plus an in-code caller check on every HTTP request.
- Every incident value is untrusted: format-validated, KQL-parameterised, card-sanitised.
- Every action runs the same pipeline: kill switch, idempotency, guards (fail closed), approval, DryRun, then the call, then one audit row.
- Approvals re-validated live in Entra; self-approval refused.
- Fan-out caps and no blind retries of state-changing calls.

**Data**
- Two secrets in total (the workflow URLs), in Key Vault, set-only for the pipeline.
- Config holds IDs only; secret-looking values are refused before deployment.
- Shared key off on Function storage; secure inputs and outputs on approval workflow actions.
- Retention: audit 90 days interactive and 730 total, telemetry 30 days.

**Operations**
- Kill switch at three levels, fastest first (runbook).
- New clients start in `DryRun` for at least a week.
- Detections on the kit itself: action on a protected target, runaway automation, failed actions, zero invocations, Logic App and Function failures.
- Quarterly review of protected and approver groups, allowlists, indicators and connections (runbook).

**Supply chain**
- Releases are tags on `main`; infra, scripts and schemas taken from the tag; assets checked against `SHA256SUMS`.
- GitHub environments: `main` only, required reviewers, OIDC, no stored secrets.
- Actions pinned by SHA, updated by Dependabot. CI has no Azure access and never runs on a client runner.
- Client config is schema-validated and checked for leftover placeholders in CI and before every deployment.

## 8. Residual risks and recommended hardening

Items from [architecture.md section 9](architecture.md#9-residual-risks-and-open-items), plus what this model adds. "Recommended" items aren't built; each is a decision for the MSP or client.

| ID | Risk | Threats | Why it remains | Recommended |
|---|---|---|---|---|
| R1 | `AzureSentinel` service tag is shared by every Azure customer | TM-02 | Platform limit | Keep the SAS and responder auth as the real control; rotate the workflow SAS (regenerate access keys) after any suspected leak |
| R2 | *(Mitigated)* Responder previously accepted any Sentinel workspace ARM ID the Logic App sent | TM-01, TM-03 | Mitigated: `infra/main.bicep` sets `Soar__Callers__AllowedWorkspaceResourceId` to the client's `sentinelWorkspaceResourceId` and `IncidentIntake` refuses incidents outside that workspace with HTTP 403 (failing closed on invalid IDs) | Keep `Soar__Callers__AllowedWorkspaceResourceId` set by Bicep in every client environment |
| R3 | Logic App storage keeps shared key | TM-08 | Workflow Service Plan requirement | Private endpoints and public access off already apply; rotate keys after staff changes |
| R4 | Managed identities can't be targeted by Conditional Access or ID Protection | TM-07 | Microsoft platform limit | Quarterly access review of `id-soar-responder` (Workload ID Premium + P2) |
| R5 | `svc-soar-teams` is a licensed user with a password | TM-04 | The Teams connector needs a user | Conditional Access for it: block outside the runner's egress IP, require compliant device or phishing-resistant MFA for interactive sign-in |
| R6 | No CODEOWNERS or branch protection in the repo, and no required reviewers on environments | TM-10, TM-19 | Not set up yet, and in a private repository they need a paid GitHub plan: Pro or Team for branch protection, **Enterprise for required reviewers** ([gitops.md](gitops.md#what-it-needs-from-github)). **Matters more once GitOps is on, because merging is what goes live** | Before setting `GITOPS_ENABLED`: get a plan that has them; protect `main` with required reviews and status checks; add CODEOWNERS for `playbooks/`, `clients/`, `infra/`, `scripts/SoarPermissionMap.psd1` and `.github/` |
| R7 | No signed build provenance | TM-16 | Not set up yet | GitHub artifact attestations on release assets; verify them in `deploy-client.yml` |
| R8 | No secret scanning in CI | TM-08, TM-16 | DESIGN 13.2 lists it; not built. Packages are covered: the build fails on a NuGet package with a known vulnerability, and Dependabot updates them | Enable GitHub secret scanning and push protection, if the plan has them |
| R9 | `MailboxSettings.ReadWrite` is tenant-wide | TM-07 | No narrower Graph role | Exchange RBAC for Applications to scope it to user mailboxes (to verify) |
| R10 | Not yet proven against a tenant with Defender licences | All | The dev tenant has none | [tenant-tests.md](tenant-tests.md) has a test for each thing that's left |
| R11 | Someone who is only *eligible to join* a group that holds an admin role (PIM for Groups) isn't recognised as an admin until they activate it | TM-06 | Reading those eligibilities needs another Graph permission (`PrivilegedEligibilitySchedule.Read.AzureADGroup`), which nothing else in the kit needs | Put those people in `SOAR-Protected-Identities`, or match their UPNs with `protectedIdentities.upnPatterns` |
| R12 | Someone with Contributor on the SOAR resource group could change Easy Auth, a network rule or a role assignment, or read a secret, without an alert from the kit | TM-07, TM-11 | Every deployment makes the same changes, so a simple alert would fire each time (DESIGN V13). Removing a lock does raise one | Defender for Key Vault and Defender for Resource Manager (`enableDefenderSubscriptionPlans`); a rule on `AzureActivity` in the client's Sentinel that leaves out the deploy identity |

## 9. Keeping this model current

Review this document when any of these change:

- A new playbook or response action (new threats under 4.3; check the guard and approval apply).
- A new app role in `scripts/SoarPermissionMap.psd1` (update the blast radius in section 6).
- A new inbound path, network tier or identity (update section 3 and the diagrams).
- A new release process or pipeline step (update 4.5).

Diagrams 19 to 21 are drawn in `docs/architecture/render.py`; keep threat IDs in the diagrams and section 4 in step. Rebuild the PDFs with `docs/architecture/build-pdf.sh`.
