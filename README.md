# Sentinel SOAR kit

A reusable SOAR kit for Microsoft-only environments: Microsoft Sentinel, Defender XDR, Entra ID, Intune and Microsoft 365. You say what should happen in short JSON playbooks, or with a form. Merging on GitHub makes it live. Disruptive actions are approved in Teams. Each client gets its own isolated deployment, and keeps itself up to date.

The engine is C# on Azure Functions, with the safety rules in code: protected accounts, approvals, limits, a kill switch and a full audit trail. A playbook can't switch those off.

## Run it day to day

You don't need to write code for any of these.

| I want to | Do this |
|---|---|
| Turn a playbook on or off, allow a domain, protect a user or device | New issue > **SOAR change**. A pull request opens by itself |
| Make a new playbook | Open [`studio/index.html`](studio/index.html) in a browser and fill in the form |
| See what a playbook does | Read the comment on its pull request, or [the library](docs/playbooks.md#the-library) |
| Stop everything now | Actions > **Kill switch** |
| Undo what was done on an incident | In the Defender portal: open the incident > **Run playbook** > `respond-undo` ([who can](docs/runbook.md#undo-what-the-kit-did)) |
| See what the kit has been doing | The **SOAR operations** workbook in Azure Monitor |

Guides: [playbooks](docs/playbooks.md), [going live, updates and setup](docs/gitops.md), [runbook](docs/runbook.md).

**Status:** JSON playbooks, GitOps, automatic updates and undo are new and off by default. They're tested locally, including on a real Functions host, but not yet on GitHub or in a tenant ([what's left to check](docs/gitops.md#to-verify-in-a-real-tenant)). The rest of the kit is built: responder code, Bicep, Logic App workflows, Teams cards, every quick win in [DESIGN.md](DESIGN.md) section 7, the PowerShell onboarding scripts, and the CI, release and deploy pipelines. It's tested locally (unit tests, Pester, Bicep lint, a local Functions host) and end to end in a dev tenant without Defender licences, including the Teams approval round trip ([docs/dev-testing.md](docs/dev-testing.md)). Not yet run against real Defender incidents; what that must confirm has a test plan for each item in [docs/tenant-tests.md](docs/tenant-tests.md). Before you turn GitOps on, check [what it needs from GitHub](docs/gitops.md#what-it-needs-from-github): in a private repository, its review gates need a paid plan.

- Design: [DESIGN.md](DESIGN.md) (section 11.6 lists what's built and the decisions the code made)
- **JSON playbooks**: how to write and switch them on, with every action and fact: [docs/playbooks.md](docs/playbooks.md)
- **GitOps and automatic updates**: [docs/gitops.md](docs/gitops.md)
- Architecture: components, permissions, security boundaries and how it works inside, with 21 Azure diagrams: [docs/architecture.md](docs/architecture.md) (PDF: [docs/architecture.pdf](docs/architecture.pdf), diagrams at full size: [docs/architecture-diagrams.pdf](docs/architecture-diagrams.pdf))
- What changed, and what to do when you update: [CHANGELOG.md](CHANGELOG.md)
- **Threat model and how it's secured**: STRIDE threats per data flow, attack paths, blast radius per identity, every control in one list, residual risks: [docs/threat-model.md](docs/threat-model.md) (PDF: [docs/threat-model.pdf](docs/threat-model.pdf))
- Deployment and onboarding: [docs/deployment.md](docs/deployment.md). **All client placeholders are in one file**, `clients/<client>/soar.config.json`; `pwsh scripts/Test-ClientConfig.ps1 -Client <client>` lists any still to fill in
- Developer guide: [docs/development.md](docs/development.md)
- **New here? Start with the phishing starter**: one Function, one Logic App and an approval email that soft deletes a phish, with its own design doc, diagrams, Bicep and tests: [samples/phishing-starter/DESIGN.md](samples/phishing-starter/DESIGN.md)
- **Adding a new action or enrichment source in C#**, with starter templates: [docs/extending.md](docs/extending.md) and [templates/](templates/README.md)
- Dev tenant testing without Defender licences: [docs/dev-testing.md](docs/dev-testing.md)
- Verification evidence (local end-to-end tests, scans, and what remains untested): [docs/verification.md](docs/verification.md)
- What still needs a real tenant, with a test plan for each: [docs/tenant-tests.md](docs/tenant-tests.md)
- Runbook (kill switch, rollback, protected targets): [docs/runbook.md](docs/runbook.md)

## Quick start

Needs the .NET 10 SDK (see `global.json`). PowerShell 7.4+ with Pester 5 and PSScriptAnalyzer for the scripts, and the Bicep CLI for `infra/`.

```sh
dotnet build SentinelSoarKit.slnx
dotnet test --solution SentinelSoarKit.slnx
pwsh -c 'Invoke-Pester scripts/tests'
pwsh scripts/Test-ClientConfig.ps1           # validates clients/*/soar.config.json and release.json
dotnet run --project tools/soar -- check     # checks playbooks and runs their tests
az bicep build --file infra/main.bicep --stdout > /dev/null && az bicep lint --file infra/main.bicep
```

To run the whole Function app locally with no tenant, see [Run with Aspire](docs/development.md#run-with-aspire) (one command, with the Aspire dashboard) or [Run locally without Aspire](docs/development.md#run-locally-without-aspire).

## How it works

1. A Sentinel automation rule runs a thin Logic App workflow: `notify` and `respond-playbooks` (JSON playbooks) for every new incident, plus one of `respond-user`, `respond-device`, `respond-email`, `respond-ioc`, `respond-inbox-rule` or `respond-oauth-consent` when the incident matches. All but `notify` run again when an alert is added to an incident.
2. The workflow POSTs the incident trigger body unchanged to `POST /api/incidents/{playbookType}`.
3. The responder checks the caller, validates every entity, and starts one Durable orchestration per playbook for the alerts that playbook hasn't had yet. It returns 202.
4. The orchestration enriches the incident, asks the **decision engine** (or the JSON playbook) what to do, runs the Auto steps, puts approval-gated steps on one Teams adaptive card, waits, re-checks the approver, then runs them.
5. Every action goes through the same pipeline: kill switch, per-action switch, idempotency, **guards**, approval check, DryRun, the API call, one audit row in `SoarAudit_CL`.
6. It ends with one incident comment and `soar-*` tags.

## What's built

| Area | Where | Notes |
|---|---|---|
| Response actions | `src/Soar.Core/Actions` | Revoke sessions, disable user, confirm compromised, force password change, isolate device, AV scan, collect package, block indicator, soft delete email, delete inbox rule, revoke OAuth grant, restrict app execution, quarantine file, add a task, tag, assign, set severity, close incident, notify Teams. Undo where the API allows. |
| JSON playbooks | `playbooks/`, `src/Soar.Core/Playbooks` | 19 ready to use. 40 facts for conditions, your own KQL lookups, tests in the file, a mode for each client, a runs-per-hour limit. |
| GitOps and updates | `.github/workflows`, `scripts/` | Publish playbooks in about a minute, deploy on merge, update pull requests with waiting time and pilot-first rollout, changes by issue form, plain-English pull request reviews, kill switch button. |
| Playbook builder | `studio/` | A form that writes the JSON, explains it, checks it and writes a test. Runs from disk; sends nothing. |
| Workbook | `infra/workbooks` | What was done, by whom, how fast, what was refused, and what's ready to leave DryRun. |
| Action pipeline | `ResponseActionBase` | Kill switch, per-action switch, idempotency, guards, approval, DryRun, a claim so two runs can't both act, audit (DESIGN.md 11.3). |
| Guards | `src/Soar.Core/Guards` | Protected identity (group, role, UPN pattern), protected device (tag, group, list), allowlist, and a pilot group that keeps everyone else in DryRun. All fail closed. |
| Decision engine | `src/Soar.Core/Decisions` | Playbooks 6.1 to 6.6 and every quick win in section 7. Fan-out caps. Quick-win toggles. Sender block stays manual (D2). |
| Enrichment | `src/Soar.Core/Enrichment` | User, risk, sign-ins, device, threat intel and related incidents (5.4, 7.2). Each source fails soft. |
| Quick wins | `Decisions`, `Reports`, `Cards` | 7.1 phishing (copies, clicks, user escalation, clean close), 7.2 enrichment, 7.3 severity notify in business hours, 7.4 device, 7.5 risky sign-in, 7.6 inbox rules, 7.7 break-glass page, 7.8 role outside PIM, 7.9 OAuth consent, 7.10 noise reduction, 7.11 weekly report. |
| Teams cards | `src/Soar.Core/Cards` | Adaptive Card 1.4 for approvals, notifications and the weekly report. Incident text only goes in plain TextRuns (never markdown). |
| Orchestration | `IncidentWorkflow` + `src/Soar.Responder` | Durable Functions (isolated) and a weekly timer. Logic is in Core, so it's tested without the Durable runtime. |
| API clients | `src/Soar.Clients` | Graph (users, risk, mailbox rules, OAuth grants, Advanced Hunting, email remediation), Defender for Endpoint, Sentinel incidents, Log Analytics KQL, Logs Ingestion audit, Table Storage idempotency, both Logic App workflows. |
| Infrastructure | `infra/` | Bicep for both network tiers (standard, strict) plus a demo-only `none`: Flex Consumption Function, Logic App Standard, VNet, NSGs, NAT or Firewall, private endpoints and DNS, AMPLS, Key Vault, storage, runner VM, policy, locks, Defender for Cloud, diagnostics, alerts, the audit table and DCR, automation and analytics rules, RBAC, Lighthouse. |
| Logic App workflows | `infra/workflows/` | Nine thin trigger workflows, `approval` (Teams card and wait) and `post-card` (Teams and email). |
| Scripts | `scripts/` | Settings flattening, app registration, protected groups, app-role grant and drift check from one permission map, kill switch, config validation. All with `-WhatIf`. |
| Pipelines | `.github/workflows/` | `gitops.yml`, `sync-playbooks.yml`, `auto-update.yml`, `review.yml`, `change-request.yml`, `kill-switch.yml` (all in [docs/gitops.md](docs/gitops.md)), `ci.yml`, `release.yml` (release assets with SHA-256 sums, optional dev deploy), `deploy-client.yml` (OIDC, client runner, two Bicep passes, callback URLs to Key Vault, drift check, smoke test). |
| Local replay | `tools/replay` | Posts a fixture to a local responder. |
| The `soar` tool | `tools/soar` | Checks, explains, tests and packages JSON playbooks. |

## Tests

| Suite | Covers |
|---|---|
| `Soar.Core.Tests` | JSON playbooks (reading, conditions, planning, running end to end, undo, runaway limit); every action and rollback; the pipeline; guards; validation; parsing against every fixture; a decision snapshot across every fixture and playbook; every playbook end to end over fakes (approve, deny, time out, self-approval, non-approver, Off mid-run); cards; enrichment; noise reduction; KQL safety; Durable serialisation; config binding. |
| `Soar.Clients.Tests` | The playbook bundle (hot reload, keeping the last good copy, refusing another tenant's); exact Graph, Defender, Sentinel and workflow requests; paging and cycle limits; malformed replies fail closed; ETag retries; KQL injection safety; retry policy; DI wiring; SAS URLs never leak. |
| `Soar.Responder.Tests` | The whole responder against a fake Microsoft that throttles, fails, answers late, loses answers and hands out one item to a page, with several runs at once: nothing happens twice or goes unreported. HTTP intake (auth, workspace scoping, routing, validation, dedupe), the Function triggers, activities, weekly report timer, local offline/folder dev helpers, the Durable glue (instance restart rules, approval timeout, replay-safe clock), and that the Aspire service defaults stay off outside the AppHost. |
| `Soar.AppHost.Tests` | Boots the Aspire AppHost (Azurite, Functions host, replay) and checks a replayed incident's orchestration completes. Needs Docker and Core Tools 4.16+; skips without them, so it isn't in CI. |
| `Soar.Cli.Tests` | Every shipped playbook and its own tests, KQL mistakes, bundles, pull request reviews, workbook/built-in/Bicep KQL parsing, alert/scope drift checks, the replay tool, generated files and docs in step with the code. |
| `PhishStarter.Tests` | The phishing starter sample (`samples/phishing-starter`): request validation, auth, soft-delete flow, and error handling. |
| `studio/logic.test.js` | The builder page: opening and saving changes nothing, live KQL/limits validation, and the tests it writes pass in the real engine for every action and fact. |
| Pester (`scripts/tests`) | GitOps and update plans, change requests, publishing; every script with Graph and `az` mocked: idempotency, `-WhatIf` writes nothing, only enabled quick wins get roles, drift detection, secret rejection. |

Static checks: the Release build has zero warnings (warnings are errors), PSScriptAnalyzer is clean, Bicep build and lint have zero warnings, and actionlint passes.

Line coverage of hand-written code: Soar.Core 99%, Soar.Clients 99%, Soar.Responder 98%, soar CLI 97%. The Durable adapters (instance dedupe and restart, approval timeout), triggers, activities, and timer are unit-tested; the full Function host is also checked end to end with Azurite and the replay tool, covering every playbook including the approval round trip.

## Repo layout

```
src/
  Soar.Core/         Response logic. No Azure Functions dependency.
  Soar.Clients/      HTTP clients for Graph, Defender, Sentinel, Azure Monitor, Logic Apps.
  Soar.Responder/    Azure Functions app (isolated worker, Durable, timer).
  Soar.ServiceDefaults/ Aspire OpenTelemetry and health checks; on only under the AppHost.
  Soar.AppHost/      Aspire local dev harness (Azurite, responder, replay). Never deployed.
tests/
  Soar.Testing/      Shared fakes, Kit (wired core over fakes), fixtures loader.
  Soar.*.Tests/      xUnit v3 tests.
  fixtures/incidents Sanitised Sentinel trigger payloads.
infra/
  main.bicep         One deployment per client environment.
  modules/           One file per concern (DESIGN.md 12).
  workflows/         Logic App Standard project (zip-deployed).
  onboarding/        One-off subscription-scope role for the deploy identity.
  lighthouse/        Azure Lighthouse offer.
playbooks/           JSON playbooks, shared by every client.
studio/              The playbook builder page.
clients/_template/   soar.config.json (every client value, the one file to fill in), release.json (which release it runs) and bicepparam files (read it; never edited).
templates/           Starter code for a new playbook, action or enrichment source (docs/extending.md).
samples/phishing-starter/  Smallest working example: 1 Function + 1 Logic App + approval email (DESIGN.md inside).
schemas/             Schemas for soar.config.json, release.json and playbooks.
scripts/             PowerShell onboarding and operations, with Pester tests.
tools/soar/          Checks, explains, tests and packages JSON playbooks.
tools/replay/        Posts a fixture to a local responder.
docs/                Architecture, extending, deployment, development and runbook.
.github/workflows/   CI, release, deploy.
```
