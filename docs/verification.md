# Verification evidence

Summary of what has been verified locally against stand-ins and static checks, and what remains to verify in a real Microsoft tenant.

## Tested build

- **Verified code commit:** `56fe5370868548bee19475ab9928d48a1599dc81` (on `main`; this page and the accompanying documentation/release-notes commit build on top of it and re-run the full local check suite).
- **Environment:** macOS (arm64), .NET 10 SDK (`global.json`), PowerShell 7.4+ (Pester `5.9.1`, PSScriptAnalyzer `1.25.0`), Node 22, Azure Bicep CLI (`0.49.2`), `actionlint`, `gitleaks`. No Azure deployments or real tenant calls were run in this verification pass.

## Automated checks and results

| Check | Scope | Result |
|---|---|---|
| `dotnet build SentinelSoarKit.slnx -c Release` | All 15 projects (warnings are errors) | **Pass** (0 warnings, 0 errors) |
| `Soar.Core.Tests` | Guards, decision engine, JSON playbooks, pipeline, cards, KQL safety, undo | **Pass** (1,260 / 1,260) |
| `Soar.Clients.Tests` | Graph, Defender, Sentinel, Logs Ingestion, blob playbooks, retries, paging | **Pass** (212 / 212) |
| `Soar.Cli.Tests` | Shipped playbooks, bundler, PR reviewer, KQL/workbook/Bicep contracts | **Pass** (285 / 285) |
| `Soar.Responder.Tests` | Intake, Durable glue, chaos/outage E2E, undo E2E, production readiness E2E | **Pass** (219 / 219) |
| `PhishStarter.Tests` | `samples/phishing-starter` | **Pass** (22 / 22) |
| `soar check` & `soar catalog --check` | All 15 library playbooks, self-tests, generated schema/catalogue | **Pass** (15 / 15 playbooks) |
| `node --test studio/logic.test.js` | Playbook builder page logic, KQL validation, no unsafe DOM sinks | **Pass** (21 / 21) |
| Pester (`scripts/tests`) | Config validation, secret checks, permissions, kill switch, GitOps, onboarding | **Pass** (457 / 457) |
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

## What remains untested (needs a real tenant or repository owner)

Real-tenant verification plans are tracked in [tenant-tests.md](tenant-tests.md), ordered by priority:

1. Real Defender alert payloads, product names, and alert-added/merged incident triggers (T1–T6, T43–T44).
2. Private VNet deployment (`standard` and `strict` tiers), private endpoints, Easy Auth over private network, and Teams approval callback reachability (T14–T20).
3. GitHub Actions pipelines on a live private deployment repository (`deploy-client.yml`, `gitops.yml`, `sync-playbooks.yml`, `auto-update.yml`, `change-request.yml`, `kill-switch.yml`) and `FunctionAppLogs` alerts (T11–T12).
4. Defender for Office 365 Plan 2 phishing flow end-to-end including Advanced Hunting columns and undo (T27–T30).
5. Defender for Endpoint Plan 2 device reads, isolation confirmation, offline cancel, and undo (T21–T26).
6. Entra ID P2 risk confirmation, role lookups, Exchange mailbox folder reads, and `respond-undo` from the Defender portal (T7–T8, T13, T31–T37).

**Repository owner items before first client:** choose and add a licence, enable GitHub secret scanning and push protection, and configure `main` branch protection and environment reviewers.
