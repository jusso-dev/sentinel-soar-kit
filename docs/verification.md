# Verification evidence

Summary of what has been verified locally against stand-ins and static checks, and what remains to verify in a real Microsoft tenant.

## Tested build

- **Verified code commit:** `62f9be1d53876936acf59a9370ca37b43b23d921` (on `main`; this page and the accompanying documentation/release-notes commit build on top of it and re-run the full local check suite).
- **Environment:** macOS (arm64), .NET 10 SDK (`global.json`), PowerShell 7.4+ (Pester `5.9.1`, PSScriptAnalyzer `1.25.0`), Node 22, Azure Bicep CLI (`0.49.2`), `actionlint`, `gitleaks`. No Azure deployments or real tenant calls were run in this verification pass.

## Automated checks and results

| Check | Scope | Result |
|---|---|---|
| `dotnet build SentinelSoarKit.slnx -c Release` | All 15 projects (warnings are errors) | **Pass** (0 warnings, 0 errors) |
| `Soar.Core.Tests` | Guards, decision engine, JSON playbooks, pipeline, cards, KQL safety, undo, adversary/real-user | **Pass** (1,269 / 1,269) |
| `Soar.Clients.Tests` | Graph, Defender, Sentinel, Logs Ingestion, blob playbooks, retries, paging | **Pass** (212 / 212) |
| `Soar.Cli.Tests` | Shipped playbooks, bundler, PR reviewer, KQL/workbook/Bicep contracts | **Pass** (286 / 286) |
| `Soar.Responder.Tests` | Intake, Durable glue, chaos/outage E2E, undo E2E, production readiness E2E | **Pass** (219 / 219) |
| `PhishStarter.Tests` | `samples/phishing-starter` | **Pass** (22 / 22) |
| `soar check` & `soar catalog --check` | All 15 library playbooks, self-tests, generated schema/catalogue | **Pass** (15 / 15 playbooks) |
| `node --test studio/logic.test.js` | Playbook builder page logic, KQL validation, no unsafe DOM sinks | **Pass** (21 / 21) |
| Pester (`scripts/tests`) | Config validation, secret checks, permissions, kill switch, GitOps, onboarding | **Pass** (460 / 460) |
| PSScriptAnalyzer (`scripts/`) | All PowerShell scripts | **Pass** (35 files, 0 issues) |
| `Test-ClientConfig.ps1` & `Test-Workflows.ps1` | Template configs and all 11 Logic App workflows | **Pass** |
| Bicep build, lint, and `build-params` | All 32 `.bicep` files (`infra/`, `samples/`) and template `.bicepparam` files | **Pass** (0 warnings, 0 errors) |
| `actionlint` | All 9 workflows in `.github/workflows/` | **Pass** (0 issues) |
| `dotnet list package --vulnerable --include-transitive` | All 15 projects | **Pass** (0 vulnerable packages) |
| `dotnet list package --deprecated` | All 15 projects | **Explained:** `Azure.Monitor.Query` `1.7.1` is Legacy (0 CVEs) |
| `gitleaks detect --source .` | Full repository and Git history (142 commits) | **Pass** (0 real secrets; 14 false positives: 11 public Microsoft Azure/Entra GUIDs, 2 test hex strings, 1 prose doc string) |

## End-to-end scenarios exercised with stand-ins

All executed locally in throwaway copies and against `FakeMicrosoft` (real `ResponderHost` DI wiring, real HTTP clients, real retries/paging, real `IncidentIntake` callbacks, no real tenant):

1. **Onboarding from empty template (`docs/deployment.md`):** Copied `clients/_template`, confirmed `Test-ClientConfig.ps1` listed all 11 placeholders, populated config from the guide, verified `Test-ClientConfig.ps1`, `ConvertTo-AppSettings.ps1` (56 `Soar__*` settings), `Get-PermissionMap.ps1`, `az bicep build-params` (`prod` and `pilot`), and `soar bundle`. Verified `DryRun` makes zero mutating calls (`ProductionReadinessTests`).
2. **Phishing, account takeover, device isolation, and undo:** Verified malicious phishing copy removal + clicker containment + URL block; unknown lookalike user-reported phish staying open tagged `soar-clean` (`closeClean: false`); account takeover (revoke sessions, confirm compromised, approve disable); device isolation with VPN IP warning and confirmation follow-up; and `respond-undo` reversing actions only on approval.
3. **Approvals (repeated, late, unauthorised):** Verified duplicate Card 1 callbacks on a 22-action split plan (`1.1` / `2.1`) never auto-approve Card 2; late approval after timeout returns HTTP `404` with zero actions; non-approver and self-approver re-post the card until a valid approver decides; approval after FalsePositive/BenignPositive close skips action.
4. **Kill switch mid-run:** Verified flipping `Soar:Mode` to `Off` or `DryRun`, or disabling a single action (`Soar:Actions:DisableUser:Enabled=false`), while an approval card is open stops execution even after approval.
5. **Teams down:** Verified both `approval` workflow `503` and `NotPosted: true` callback stop waiting, take no unapproved actions, release the `asked-` lease for retry, and send a priority card with `onCall.emailTo`; verified `post-card` `502 TeamsPostFailed` records email delivery so retries do not spam on-call.
6. **Microsoft request limits (`429`) and missing permissions (`403`):** Verified `429` with `Retry-After` succeeds without duplicates or tripping the circuit breaker; verified persistent `403` on guard endpoints (`checkMemberGroups`, `transitiveMemberOf`, `roleEligibilitySchedules`, `machines/{id}`) fails closed (`soar-skipped:guard-error`, zero mutations), persistent `403` on actions fails cleanly without unsure undo entries, and `403` on hunting never marks a phish clean.
7. **Update and rollback (`docs/gitops.md`):** Simulated tagged releases `v1.0.0` and `v1.1.0` in a throwaway Git repo; verified `Get-UpdatePlan.ps1` wait days and pilot-before-prod soak days, `Set-ClientRelease.ps1` upgrading pilot then prod, `Get-GitOpsPlan.ps1`, rolling prod back to `v1.0.0` with `updates.pause`, and Bicep parameter compilation at both releases.

## Real-user and adversarial review (v0.1.1)

Exercised locally starting from the published `v0.1.0` release and its docs against stand-ins:

- **Real-user scenarios (3 faults found and fixed):**
  1. *Engineer onboarding a second client (E3, no Defender for Endpoint, no Entra ID P2, `strict` tier, intentional typos/missing fields):* `Test-ClientConfig.ps1` caught wrong GUIDs, undersized `/24` on `strict`, and half-finished placeholders, but `Get-PermissionMap.ps1` still required `WindowsDefenderATP` and Identity Protection roles and `block-indicator` still planned against Defender. Fixed in `Get-PermissionMap.ps1`, `DecisionEngine`, and `PlaybookPlanner` (with Pester and xUnit tests).
  2. *3 am analyst on approval and undo cards:* `respond-undo` cards suggested blocking the sender on a false-positive restore, omitted user UPNs when the incident only had an object ID, and approval cards omitted `CorrelationId`. Fixed in `SoarCards`, `UndoPlanner`, and `WorkflowServices`.
  3. *Manager auditing what was done to an account last week and why:* the workbook's **Every action** table lacked incident number and title, and `docs/runbook.md` lacked a UPN + Object ID audit query. Fixed in `infra/workbooks/soar-operations.json` (joined with `SecurityIncident`, verified by `QueryColumnsTests` and `InfraContractTests`) and `docs/runbook.md`.
- **Adversarial scenarios (1 fault found and fixed; remaining controls held):**
  - *Fixed — Phishing near-copy search poisoning:* shared-service domains (`microsoft.com`, `sharepoint.com`, `aka.ms`, etc.), empty-file hashes, and allowlisted file hashes are now excluded from near-copy matching (while still checked against threat intel), and `EmailCopies` orders exact reported copies and same-sender/subject copies ahead of loose near-copies before `| take`.
  - *Held — Hostile text injection:* KQL `Kql.Let` base64-JSON binding, `CardText.Html`, `CardText.Safe` (bidi/control stripping), Adaptive Card `TextRun` rendering, `SoarCards.PowerShellQuote` (ASCII + curly quote escaping), and `LookupQuery.Check` all refused injection attempts (`AdversaryAndRealUserTests`).
  - *Held — Forged, replayed, or altered callbacks & compromised approver:* `CallerAuthorizer` rejected conflicting `tid`/`appid`/`azp` claims and missing roles; `CardId` matching prevented duplicate Card 1 callbacks from approving Card 2; late callbacks returned `404`; self-approval was blocked for user and OAuth grant actions; protected-identity/device/allowlist guards still ran after valid approval.
  - *Held — Alert floods and rate limits:* Low/Medium alert floods never suppressed a High incident notification (`MarkDuplicate` requires `severity >= current` and a prior card); `MaxRunsPerHour` downgraded noisy JSON playbooks to Approval.
  - *Held — Cross-client isolation and GitHub workflow security:* `BlobPlaybookSource` enforces `tenantId`; scripts reject path traversal in client/playbook names; `ci.yml` (`contents: read`), two-job `review.yml`, `main`-only deploy workflows, `change-request.yml` author checks (`OWNER`/`MEMBER`/`COLLABORATOR`, `env:` quoting, PR-only), and SHA-pinned Actions held.

## Second review (v0.1.2)

Verified code commit `1780768`, with this page and the release notes on top. `infra/`, `samples/` and `.github/` are the same as in v0.1.1, so the Bicep, `actionlint` and vulnerable-package rows above weren't run again. `gitleaks` was: 15 hits, none from a commit since v0.1.1 (test dummies and public IDs, as before). The rest were run too: `Soar.Core.Tests` 1,281, `Soar.Clients.Tests` 212, `Soar.Cli.Tests` 286, `Soar.Responder.Tests` 220, the sample, the playbook and builder checks, Pester and PSScriptAnalyzer all passed.

**Found and fixed**

- An undo card made before another incident asked for the same containment could still lift it. Email is checked mailbox by mailbox.
- A very long inbox rule or app name could cut the forwarding address or permissions off a card.
- Nothing said how to set up a deployment repository, what to delete outside the resource group when a client leaves, what needs rotating, or how to cover an approver on leave.

**Tried and held**

- *Update and go back:* with the published v0.1.0 and v0.1.1 (checksums match) and local repositories standing in for GitHub, a made-up client went to v0.1.1 and back. Only `release.json` changed, the tags passed `release.yml`'s check that they're on `main`, and all 460 script tests passed with the client folder in the repository. A squash merge of the update fails that check, which the guide now says.

**Read in the code or covered by existing tests, not tried again:** actions interrupted halfway; the cards of a long plan are answered one at a time and denying one doesn't deny the next; fan-out, hourly and repeat limits (the gaps are in the [runbook](runbook.md#security-data-handling-and-known-limits)).

**Not tried:** changing a JSON playbook while its card waits; answering cards on a phone; removing a client or rotating a secret in a real subscription; `gh repo create` and the release workflow in a real private repository.

## What remains untested (needs a real tenant or repository owner)

Real-tenant verification plans are tracked in [tenant-tests.md](tenant-tests.md), ordered by priority:

1. Real Defender alert payloads, product names, and alert-added/merged incident triggers (T1–T6, T43–T44).
2. Private VNet deployment (`standard` and `strict` tiers), private endpoints, Easy Auth over private network, and Teams approval callback reachability (T14–T20).
3. GitHub Actions pipelines on a live private deployment repository (`deploy-client.yml`, `gitops.yml`, `sync-playbooks.yml`, `auto-update.yml`, `change-request.yml`, `kill-switch.yml`) and `FunctionAppLogs` alerts (T11–T12).
4. Defender for Office 365 Plan 2 phishing flow end-to-end including Advanced Hunting columns and undo (T27–T30).
5. Defender for Endpoint Plan 2 device reads, isolation confirmation, offline cancel, and undo (T21–T26).
6. Entra ID P2 risk confirmation, role lookups, Exchange mailbox folder reads, and `respond-undo` from the Defender portal (T7–T8, T13, T31–T37).

**Repository owner items before first client:** choose and add a licence, enable GitHub secret scanning and push protection, and configure `main` branch protection and environment reviewers.
