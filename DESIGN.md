# Sentinel SOAR toolkit: design

**Owner:** Justin Middler
**Clients:** the MSP's Microsoft-only clients. A reusable kit, deployed once per client tenant.
**Status:** Draft v0.8, 23 Dec 2026. Kit fully built and tested locally (section 11.6). Not yet deployed to any tenant: phase K0 (dev tenant) is next.
**Repo:** `jusso-dev/sentinel-soar-kit` (private)

**Changelog**

- v0.1, 17 Nov 2026: first draft.
- v0.2, 17 Nov 2026: Justin's decisions D1 to D7, default quick wins, Microsoft-only threat intel, multi-client kit structure.
- v0.3, 17 Nov 2026: made provider-neutral (no MSP branding), repo moved to `jusso-dev/sentinel-soar-kit`.
- v0.4, 17 Nov 2026: network isolation and hardening (section 10), Logic App Standard instead of Consumption, standard and strict network tiers, private deployment path, updated costs.
- v0.8, 23 Dec 2026: ready for Sentinel leaving the Azure portal on 31 March 2027. Nothing decides on an incident's title any more, and incidents that grow or merge are handled (decision D14, new section 5.7).
- v0.7, 23 Dec 2026: JSON playbooks, GitOps and automatic updates (decisions D10 to D13), an operator trigger for undo, six more actions, and the operations workbook. How they work is in `docs/architecture.md` section 19; how to use them in `docs/playbooks.md` and `docs/gitops.md`.
- v0.6, 18 Nov 2026: rest of the kit built: Bicep (`infra/`), Logic App Standard workflows, Teams adaptive cards, quick wins 7.2, 7.3 and 7.6 to 7.11, the rest of the phishing flow (7.1), PowerShell onboarding scripts with Pester tests, and release and deploy pipelines. Section 11.6 rewritten with build status, the decisions the code made (C1 to C26) and deviations from this design (V1 to V14). Section 19 updated with what the dev tenant must confirm.
- v0.5, 17 Nov 2026: responder code built (`src/`, `tests/`), with 313 unit tests. New section 11.6 lists what's built and the decisions the code made where the design was open or inconsistent. Section 11.2 structure updated to match the code. Section 13.2 notes the CI runner choice. Section 19 updated.

---

## Decisions (17 Nov 2026)

Justin answered the provider-side open questions from v0.1. These are now settled and the rest of the document follows them.

| # | Question | Decision |
|---|---|---|
| D1 | Teams approvals: Logic App connector or C# Teams bot? | **Logic App Teams connector.** It's the design. A C# Teams bot is a possible later option only (section 5.5). |
| D2 | Sender blocking: automate or manual? | **Manual in v1.** The Teams card gives the approver a clear one-step instruction and a direct link to the Tenant Allow/Block List. A PowerShell function for Exchange is an optional later phase (section 6.5). |
| D3 | Is there an existing test tenant? | **No.** Testing uses a Microsoft 365 developer sandbox or E5 trial tenant where eligible, plus a DryRun pilot in each client tenant with a scoped pilot group (sections 13.1 and 14). |
| D4 | Can the self-hosted runners deploy to Azure? | **Yes, confirmed.** Removed as a risk. |
| D5 | One client or reusable? | **Reusable kit for Microsoft clients.** One codebase, versioned releases, per-client parameter and config files, one deployment per client tenant, no shared runtime across clients (sections 12, 13 and 17). |

Also decided on 17 Nov 2026:

- **D6 Threat intel sources.** Enrichment uses only threat intelligence already inside Defender and Sentinel: Sentinel threat intelligence (the `ThreatIntelIndicators` table and its connectors, including the Microsoft Defender Threat Intelligence connector), Defender XDR custom indicators, Defender verdicts, Advanced Hunting, and MDTI features where the client is licensed. No third-party or free external feeds (section 5.4).
- **D7 Default quick wins.** The kit ships a default set of low-risk automations enabled for every client, phishing first (section 7). All start in DryRun.
- **D8 Provider-neutral (17 Nov 2026).** The design carries no MSP branding and lives in its own repo, `jusso-dev/sentinel-soar-kit`. Public since 27 December 2026: it holds the kit only. Clients' configuration belongs in a private deployment repository ([docs/gitops.md](docs/gitops.md#what-it-needs-from-github)).
- **D9 Locked-down networking (17 Nov 2026).** Managed identity is the start, not the whole answer. Every client deployment is network-isolated: Function app private-only, Logic App Standard calling it over the VNet, private endpoints for storage, Key Vault and telemetry, restricted egress, and deployment from a runner inside the client's VNet. Two tiers per client: standard and strict (section 10).

Decided on 23 Dec 2026, when Justin asked for a kit less technical security teams can run:

- **D10 Playbooks in JSON.** New playbooks are JSON files, not C#. This changes goal 2: the *actions, guards, approval and audit* stay in unit-tested C#, and JSON only chooses which actions run on what, and when. JSON can't loosen any of the C# rules. The seven built-in playbooks stay in C#.
- **D11 GitOps.** What's merged on `main` is what clients run. Playbook changes are published without a deployment; settings and release changes deploy. Client environments keep their reviewers.
- **D12 Automatic updates by pull request.** Clients choose how far and how fast they follow releases, production can follow a pilot, and a person merges by default.
- **D13 A builder page, not a portal.** `studio/` is a static page that writes a playbook file and opens GitHub. This narrows the "no UI" non-goal: there's still no hosted app, no sign-in and nothing that reaches a tenant.
- **D14 Alerts, not incidents, are what the kit responds to.** In the Defender portal an incident is a container that Defender names, renames, adds to and merges. Alerts keep their ID and name. So playbooks match on alerts, each run is about the alerts it matched, and the kit remembers which alerts each playbook has had (section 5.7).

## 1. Purpose and scope

The MSP's Microsoft-only clients run Microsoft Sentinel, Defender XDR (Defender for Endpoint, Defender for Office 365, Defender for Identity, Defender for Cloud Apps), Entra ID, Intune and Microsoft 365. They want incidents handled faster and more consistently without buying a separate SOAR product. In this document "the client" means any one of them.

This document describes a small, code-first SOAR kit that the MSP (the operator) builds once and deploys, per client, into each client's own tenant. It uses what Microsoft already ships for orchestration and puts our response logic in C#.

In scope:

- Sentinel automation rules for triage, assignment and tagging.
- A default set of quick-win automations enabled for every client (section 7).
- A C# Azure Functions app (the **responder**) holding all response logic.
- Thin Logic Apps that exist only because Sentinel needs a playbook to start automation.
- Human approval in Teams for disruptive actions.
- Network isolation and platform hardening for every deployment (section 10).
- Infrastructure as code, CI/CD, testing and operations.
- Tuning Defender XDR's built-in automation (AIR and attack disruption) so it and our toolkit don't fight each other.

Out of scope:

- Detection engineering beyond a starter set of analytics rules.
- Third-party SOAR, ticketing or non-Microsoft security tools.
- Data connectors and ingestion design (assumed already in place).
- 24x7 SOC staffing. This toolkit supports whoever is on call; it doesn't replace them.

## 2. Goals and non-goals

### Goals

1. Contain the common incident types (compromised user, compromised device, phishing, known-bad indicator) within minutes, with a human approving anything disruptive.
2. Every action, guard and approval rule in version-controlled, unit-tested C#. Playbooks in C# or in reviewed, tested JSON (D10). No business logic in Logic App designers.
3. Least privilege. One managed identity per role, no client secrets, no stored passwords.
4. Every automated action is logged to Sentinel with who, what, why and the result.
5. Automation can never disable a break-glass or admin account, or isolate a protected server.
6. Low cost. A small client should pay tens of dollars a month for the automation layer, not hundreds.
7. Reusable. One versioned kit, per-client config, one isolated deployment per client tenant.

### Non-goals

- Replacing Defender XDR AIR or attack disruption. Those stay on and do the endpoint and email work they already do well.
- Fully autonomous response for high-impact actions. Version 1 keeps a human in the loop for isolation, account disable and user escalation. The one exception is soft deleting email that Defender has already judged malicious (quick win 7.1), which is recoverable.
- A hosted UI. Analysts work in the Defender portal and Teams. The playbook builder is a static page (D13).
- A shared multi-tenant runtime. Each client gets its own deployment in its own tenant, and nothing runs across clients.
- Third-party or free external threat intel feeds (decision D6).

## 3. Platform facts that shape the design

These come from current Microsoft Learn docs and drive most of the decisions below.

- **Sentinel is moving into the Defender portal.** After 31 March 2027 Sentinel won't be supported in the Azure portal and all customers will use it in the Defender portal ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal)). Moving has no extra cost ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender)). We design for the Defender portal from day one.
- **Automation rules can't call an Azure Function directly.** Their actions are assign owner, change status, change severity, add tags and run playbook ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/create-manage-use-automation-rules)). A "playbook" here means a Logic App with the Sentinel incident or alert trigger. So a thin Logic App is the supported bridge from Sentinel to our code.
- **Two automation rule types now exist in the Defender portal.** Standard rules stay workspace-scoped, trigger on incidents and alerts, and are the only ones that can run Logic App playbooks. Enhanced rules are tenant-scoped, alert-centric and can only run "generated playbooks" or update alerts ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/siem-defender-create-automation-rules), [Andrew Blumhardt](https://www.techchat.blog/2026/06/16/closer-look-at-sentinel-automation-in-the-defender-portal/)). Enhanced rules and generated playbooks are in preview.
- **Generated playbooks are Python, not C#.** They are code-based, run for at most 10 minutes, don't support external libraries and are capped at 100 per tenant ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/siem-defender-automation)). Useful to watch, not a fit for a C# codebase today.
- **Defender playbook families.** The Defender portal supports Logic Apps with the new "Microsoft Defender SOC alert" or "SOC case" trigger, generated playbooks, and existing Sentinel-connector Logic Apps, which "remain supported on cases and incidents as the incident experience transitions to cases" ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks)).
- **Defender XDR already automates a lot.** AIR remediates per device group automation level, and attack disruption can isolate devices and disable users automatically. Both support exclusions for critical accounts, device groups and IPs ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption-exclusions), [Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/m365d-configure-auto-investigation-response)).

### Can we skip the Logic App entirely?

Short answer: not cleanly, today. Options considered:

| Option | Verdict |
|---|---|
| Automation rule runs a thin Logic App, Logic App calls the Function | **Chosen.** Supported, documented, works in both portals. Logic App is 2 to 3 actions with no logic. |
| Enhanced automation rule runs a generated playbook that calls our Function over HTTP via a custom integration profile | Possible in theory. Preview, Python-only, alert-scoped. Revisit when GA. **To verify.** |
| Timer-triggered Function polls Graph `security/incidents` for new incidents | Pure code, no Logic App. Adds latency (polling interval) and we own the state tracking. Keep as a fallback if Logic Apps become a problem. |
| Defender XDR streaming API to Event Hub, Function on Event Hub trigger | Streams hunting events and alerts, not incidents. More moving parts and cost. Not for v1. **To verify** whether incident-level events are available. |

## 4. Architecture overview

```mermaid
flowchart LR
    subgraph Detect["Detection (Microsoft)"]
        XDR[Defender XDR<br/>MDE / MDO / MDI / MDCA]
        AR[Sentinel analytics rules]
    end

    subgraph Portal["Defender portal (unified SecOps)"]
        INC[Incident / case]
        AUTO[Standard automation rules<br/>triage, tag, assign]
        AIR[AIR + attack disruption<br/>built-in, with exclusions]
    end

    subgraph Azure["Client Azure subscription: rg-soar-prod"]
        LA[Thin Logic Apps<br/>Sentinel trigger + HTTP call]
        FN[Responder Function app<br/>C# .NET isolated, Durable]
        KV[Key Vault]
        ST[Storage<br/>idempotency + Durable state]
        AI[Application Insights]
        DCR[Data collection rule<br/>SoarAudit_CL]
        APPR[Approval Logic App<br/>Teams card, wait, callback]
    end

    subgraph Targets["Response targets"]
        MDEAPI[Defender for Endpoint API]
        GRAPH[Microsoft Graph<br/>users, riskyUsers, email remediation]
        EXO[Exchange Online<br/>Tenant Allow/Block List]
        SENT[Sentinel incidents API<br/>comments, tags, close]
    end

    TEAMS[Teams SOC channel]

    XDR --> INC
    AR --> INC
    XDR -.-> AIR
    INC --> AUTO
    AUTO -->|Run playbook| LA
    LA -->|HTTPS, managed identity| FN
    FN --> KV
    FN --> ST
    FN --> AI
    FN -->|Logs Ingestion API| DCR
    FN -->|needs approval| APPR
    APPR <--> TEAMS
    APPR -->|decision callback| FN
    FN --> MDEAPI
    FN --> GRAPH
    FN --> EXO
    FN --> SENT
```

Flow for one incident:

1. Defender XDR or a Sentinel analytics rule raises an incident.
2. A standard automation rule triages it (severity, tags, owner) and, if it matches a playbook's conditions, runs the matching thin Logic App.
3. The Logic App passes the incident ARM ID and entities to the responder Function over HTTPS, authenticating with its managed identity. It returns as soon as the Function accepts (HTTP 202).
4. The responder starts a Durable Functions orchestration. It enriches the incident, checks the safety guards, and decides: run now, ask for approval, or skip.
5. For approval-gated actions it starts the approval Logic App, which posts an adaptive card to Teams and waits. The decision comes back to the orchestration as an external event.
6. The responder calls the Defender, Graph or Exchange APIs, then writes a comment and tags back to the incident and an audit row to `SoarAudit_CL`.

## 5. Components

### 5.1 Automation rules

Managed as code (Bicep `Microsoft.SecurityInsights/automationRules`). Starter set:

| Order | Rule | Trigger | Actions |
|---|---|---|---|
| 1 | Triage: noise suppression | Incident created, every alert in known-benign list | Tag `auto-closed-benign`, close as Benign Positive |
| 10 | Triage: high severity | Incident created, severity High | Assign to on-call owner, tag `sev-high`, run `la-notify` |
| 20 | Triage: medium | Incident created, severity Medium | Tag `sev-medium`, run `la-notify` (business hours only, handled in code) |
| 50 | Compromised user | Incident created, contains Account entity and product matches identity alerts | Run `la-respond-user` |
| 51 | Compromised device | Incident created, contains Host entity, source MDE, severity Medium or above | Run `la-respond-device` |
| 52 | Phishing | Incident created, source MDO (the responder checks for phishing and user-reported alerts) | Run `la-respond-email` |
| 53 | Known-bad indicator | Incident created, contains IP, URL or FileHash entity | Run `la-respond-ioc` |

The conditions are deliberately loose. The responder makes the real decision in code, where it can be tested. The quick wins in section 7 add a few more rules and analytics rules; all are templated and switched per client in config. The rules from 50 up also run when an alert is added to an incident (section 5.7).

### 5.2 Thin Logic App triggers

One **Logic App Standard** per client, holding one stateful workflow per playbook type, all from the same Bicep template. Standard rather than Consumption because it's the only Logic App type that can call the Function app's private endpoint (section 10.3). Each workflow has exactly:

1. Trigger: **Microsoft Sentinel incident** (connector authenticated with the Logic App's system-assigned managed identity).
2. Action: **HTTP POST** to `https://<func>.azurewebsites.net/api/incidents/{playbookType}` (resolved to the private endpoint through private DNS), authentication *Managed identity*, audience = the Function app's Entra app ID URI. Body is the trigger payload unchanged.
3. Response handling: fail the run if the Function doesn't return 202, so failed runs show in Sentinel and raise an alert (section 15).

No conditions, loops or variables. If someone wants to add logic to a Logic App, it goes in C# instead.

Why one workflow per type rather than one generic workflow: automation rules pick a playbook by name, and separate workflows give per-type run history and let us disable one type without touching the rest.

When the client's incidents fully move to the "case" model, we may need to switch the trigger to the Defender SOC case trigger. The Function contract stays the same; only the Logic App template changes. **To verify** timing against the [run playbooks page](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks).

### 5.3 Responder Function app

- C# on the .NET isolated worker model, Azure Functions **Flex Consumption** plan.
- **Durable Functions** for anything that waits (approvals, polling a machine action until it completes).
- No public inbound access: reachable only through its private endpoint (section 10.4).
- HTTP triggers protected by App Service Authentication (Entra). Only the Logic App managed identities and the approval callback are allowed callers, enforced by an app role check in code as well as Easy Auth.
- One user-assigned managed identity for outbound calls (see section 8).
- Action library: each response is a class implementing `IResponseAction` (section 11).

### 5.4 Enrichment

Before any decision, the responder builds an `IncidentContext`. Per decision D6, it only uses data already inside the client's Microsoft tenant: Entra, Defender XDR and Sentinel. No third-party or free external reputation feeds, so no extra data leaves the tenant and nothing new needs a contract.

| Enrichment | Source | Used for |
|---|---|---|
| User: department, manager, account enabled, last sign-in, directory roles, group membership | Graph `users`, `memberOf`, role assignments | Protected-identity check, Teams card detail |
| User risk level and risk detections | Graph `identityProtection/riskyUsers` and `riskDetections` (Entra ID P2) | Decide whether to confirm compromised |
| Recent sign-ins: country, IP, app, result | Advanced Hunting (`AADSignInEventsBeta` or `EntraIdSignInEvents`) or Sentinel `SigninLogs` (**to verify** which table the client has, and current table names) | Geo and impossible-travel context |
| Device: OS, exposure, risk score, tags, device group, onboarding state | Defender for Endpoint `machines` API | Protected-device check, isolation type |
| IP, domain, URL, file hash matches | Sentinel `ThreatIntelIndicators` table (and `ThreatIntelObjects` for actor context), fed by the Microsoft Defender Threat Intelligence data connector and any other Microsoft TI connectors the client has ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/work-with-threat-indicators?tabs=defender-portal)) | Raise confidence on known-bad |
| Existing Defender custom indicators | Defender for Endpoint `indicators` API | Avoid duplicate blocks, spot already-blocked IOCs |
| Defender verdicts | Alert and evidence verdicts on the incident; email `ThreatTypes`, `DetectionMethods` and delivery details in `EmailEvents`; attachment and URL detail in `EmailAttachmentInfo` and `EmailUrlInfo`; clicks in `UrlClickEvents` | Phishing decisions (section 7.1) |
| File prevalence and first-seen, over 30 days | Advanced Hunting (`DeviceFileEvents`, Defender for Endpoint Plan 2) | Device response decisions: shown on the card and the comment |
| MDTI articles, host and reputation data | Defender portal threat intelligence, only where licensed (**to verify**: Graph `security/threatIntelligence` API licensing after MDTI was folded into Defender and Sentinel) | Optional extra context, never required |
| Related incidents in last 7 days | Sentinel incidents API or KQL | Spot repeat offenders |

Notes:

- Sentinel stopped ingesting into the legacy `ThreatIntelligenceIndicator` table after 31 July 2025. All kit queries use `ThreatIntelIndicators` and `ThreatIntelObjects` ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/work-with-stix-objects-indicators)).
- Microsoft Learn still describes standard and premium Defender Threat Intelligence connectors, with premium needing the MDTI API Access SKU ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/connect-mdti-data-connector)). Community changelogs report that the premium connector was removed from Content hub in mid-2026 as part of "MDTI convergence", with its data moving into the free connector ([Azure-Sentinel PR #14791](https://github.com/Azure/Azure-Sentinel/pull/14791)). **To verify** the current connector name and what data each client gets before onboarding. The kit only needs whatever lands in `ThreatIntelIndicators`.
- Advanced Hunting queries go through Graph `security/runHuntingQuery` with `ThreatHunting.Read.All` ([Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)). The older Defender advanced hunting endpoints are retired and stop returning data on 1 February 2027, so the kit doesn't use them ([Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview?view=graph-rest-1.0)).
- A missing TI match isn't treated as "clean". It just means no extra confidence.

Enrichment is written to the incident as a single formatted comment, so the analyst sees it in the portal whether or not any action runs.

### 5.5 Approval flow in Teams

Disruptive actions wait for a named approver. Per decision D1, approvals use the Logic App Teams connector.

**Design: approval Logic App (thin).** The responder starts `la-approval` with the card content. The Logic App uses the Teams connector action *Post adaptive card and wait for a response* in the client's SOC channel, then POSTs the response (approve or deny, responder UPN, comment) back to the Durable orchestration's callback URL. The card content and the decision handling are built in C#; the Logic App only posts and waits.

Office 365 connectors (incoming webhooks) in Teams are retired, so we don't use them ([Microsoft 365 Dev Blog](https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/)). The Teams connector needs a connection authorised by a licensed account. Each client gets a dedicated, non-privileged service account for this, not a person.

**Possible later: C# Teams bot.** Not planned. If the connector ever becomes a problem (connection expiry, card limits), an Azure Bot plus a small C# Teams app could replace `la-approval` without changing the orchestration, because the callback contract stays the same.

Approval rules in code:

- The approver must be in the Entra group `SOAR-Approvers`. The responder checks this; it doesn't trust the card alone.
- The approver can't be the subject of the action (no approving your own account disable).
- Timeout: 30 minutes for High, 4 hours for Medium. On timeout the orchestration takes no action, comments on the incident and posts a card listing what wasn't done: to the priority channel for High, otherwise the SOC channel. The same card goes out when the approval card couldn't be posted, or only people who can't approve answered it.

### 5.6 Incident write-back

Every orchestration ends by updating the incident:

- Comment with enrichment, decision, actions taken and links to the Defender action centre.
- Tags: `soar-actioned`, `soar-approved-by:<upn>`, `soar-skipped:<reason>`, `soar-failed`.
- Close only for the noise-suppression path. The responder never closes a true positive by itself in v1.

Write-back uses the Sentinel incidents ARM API, for example incident comments at api-version 2025-09-01 ([Microsoft Learn](https://learn.microsoft.com/en-us/rest/api/securityinsights/incident-comments?view=rest-securityinsights-2025-09-01)). Graph `security/incidents` is an alternative once all incidents live in the Defender portal. **To verify** which gives better parity for Defender-originated incidents after the move.

### 5.7 Incidents that grow, merge and change name

Sentinel leaves the Azure portal on **31 March 2027**. In the Defender portal, Defender's correlation [adds alerts to incidents, merges incidents and names them itself](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation). By default, incidents from Sentinel's own analytics rules are [left out of this](https://learn.microsoft.com/en-us/defender-xdr/exclude-analytics-rules-correlation); Defender's product alerts aren't, and a tenant can turn it on for the rest.

| What Defender does | What the kit does |
|---|---|
| Names and renames incidents | Never decides on a title. Rules, JSON triggers, known-benign rules and the duplicate check use the names of the alerts, or of the analytics rules behind them. Only an incident with no alerts at all, made by hand, falls back to its title |
| Adds an alert to an existing incident | Every `respond-*` rule also runs on "alert added". An alert ledger in the state table records which run had which alert, so only new ones start a run |
| Merges two incidents | Skips the one tagged `Redirected`. On the other, the ledger recognises alerts that moved, by ID, so they aren't handled twice. Undo follows them back to what was done on the old incident |
| Puts unrelated alerts on one incident | Each run reads its alerts' own entities from `SecurityAlert` and acts only on those. It never closes an incident it looked at part of |
| Moves tags to the merged incident | The kit's own rules start their description with `#DONT_CORR#`, so their alerts are never merged. If someone moves one by hand, JSON playbooks skip that alert and not the incident |

When the entities of the matching alerts can't be read, the run keeps everyone on the incident and asks before each action. It never guesses.

An incident can gain an alert every few minutes. A run that finds a step already done, or already on an open approval card, drops it, and says nothing if that leaves nothing new. "Done" runs out (section 9.4): an incident can also gain an alert days later, and then the attacker is back.

The payload can also leave things out. If it counts alerts but lists none, or lists several without saying which product each is from, the kit can't tell whose alerts they are, so it keeps everyone and asks first, as above. An alert's own severity is used where it's known: a Low alert on an incident that's High because of another one doesn't confirm anyone as compromised without asking.

Two triggers for one incident can arrive at the same moment. The ledger gives each alert to one run of a playbook with an insert that only the first can make.

Sentinel's API has a condition on an alert's name (`IncidentAlertTitle`), but only in preview versions, so the automation rules match on product and the responder checks the name. That costs some workflow runs that end straight away.

**Known gap.** If an incident is merged while its approval card is open, the outcome comment goes on the old, closed one. The audit table and undo are unaffected.

## 6. Initial playbook catalogue

"Auto" means runs without a human. "Approval" means a Teams approval is required first. All actions pass the safety guards in section 9 before running.

### 6.1 Auto-triage, assign and tag

| | |
|---|---|
| Trigger | Every new incident |
| Mode | Auto |
| Actions | Automation rules set tags, owner and severity overrides. `la-notify` posts a summary card to Teams for High and Medium (Medium in business hours only). |
| Permissions | Sentinel: Microsoft Sentinel Responder on the workspace (for the Logic App identity) |
| Rollback | Edit tags or owner in the portal |

### 6.2 Compromised user: disable and revoke sessions

| | |
|---|---|
| Trigger | `la-respond-user`: identity alerts (risky sign-in, impossible travel, token theft, MDI credential alerts) |
| Mode | **Auto:** revoke sign-in sessions; confirm user compromised in ID Protection when risk is High. **Approval:** disable account. |
| Actions | 1. `POST /users/{id}/revokeSignInSessions` ([Graph](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0)). Note: revocation can take a few minutes. 2. `POST /identityProtection/riskyUsers/confirmCompromised` ([Graph](https://learn.microsoft.com/en-us/graph/api/riskyuser-confirmcompromised?view=graph-rest-1.0)). 3. After approval, `PATCH /users/{id}` with `accountEnabled: false` ([Graph](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0)). |
| Permissions | Graph app roles: `User.RevokeSessions.All`, `IdentityRiskyUser.ReadWrite.All`, `User.EnableDisableAccount.All`, `User.Read.All` |
| Rollback | Re-enable with `accountEnabled: true`; dismiss user risk via `riskyUsers/dismiss` once cleared. Session revocation has no rollback (user signs in again). |
| Notes | Password reset is **not** automated in v1. Rely on the client's risk-based Conditional Access to force a secure password change. Revisit if the client lacks Entra ID P2. |

Microsoft's own emergency revocation guidance also covers disabling devices and revoking MFA methods ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)). We leave those to the analyst in v1.

### 6.3 Compromised device: isolate

| | |
|---|---|
| Trigger | `la-respond-device`: MDE alerts Medium or above with a Host entity, where AIR or attack disruption hasn't already contained it |
| Mode | **Auto:** run quick AV scan, collect investigation package. **Approval:** isolate (Full or Selective), restrict app execution. |
| Actions | `POST /api/machines/{id}/runAntiVirusScan`, `.../collectInvestigationPackage`, `.../isolate`, `.../restrictCodeExecution` on `api.security.microsoft.com` ([isolate](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine), [scan](https://learn.microsoft.com/en-us/defender-endpoint/api/run-av-scan), [package](https://learn.microsoft.com/en-us/defender-endpoint/api/collect-investigation-package), [restrict](https://learn.microsoft.com/en-us/defender-endpoint/api/restrict-code-execution)). Defender accepts these first and carries them out later. For isolate, restrict and quarantine, the kit looks at the machine action after 1, 5 and 15 minutes and adds a second comment saying whether it took effect. When it failed, or is still pending because the device is off, the run also posts the card from section 9.2. |
| Permissions | WindowsDefenderATP app roles: `Machine.Read.All`, `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution` |
| Rollback | `.../unisolate` and `.../unrestrictCodeExecution` ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/unrestrict-code-execution)). The approval card for isolation includes a "release" follow-up. |
| Notes | Isolation API limit is 100 calls a minute and 1,500 an hour. Devices behind a full-tunnel VPN lose contact with MDE once isolated, so the card warns when one of the device's addresses is in `enrichment.vpnRanges`. Before acting, check for an existing pending or completed isolation so we don't stack actions on top of attack disruption. |

### 6.4 Block an indicator in Defender

| | |
|---|---|
| Trigger | `la-respond-ioc`: incident with IP, URL, domain or file hash entities that TI marks as malicious |
| Mode | **Auto** for hashes and URLs with high-confidence TI matches. **Approval** for IPs and domains (higher chance of blocking something the business needs). |
| Actions | `POST https://api.security.microsoft.com/api/indicators` with action Block or BlockAndRemediate, an expiry (default 30 days) and the incident ID in the description ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/post-ti-indicator)). |
| Permissions | WindowsDefenderATP app role `Ti.ReadWrite.All` |
| Rollback | Delete the indicator by ID (stored in the audit row). Expiry gives automatic rollback. |
| Notes | Allowlist in config: client domains, Microsoft ranges, partner IPs. Never block an indicator on that list. |

### 6.5 Purge phishing email and block sender

| | |
|---|---|
| Trigger | `la-respond-email`: MDO phishing or malware alerts, or a user-reported phish confirmed by AIR |
| Mode | **Auto** soft delete when Defender's verdict is malicious; **approval** otherwise (full logic in quick win 7.1). Sender block is **manual** (decision D2): the card gives a one-click link and the exact command. |
| Actions | 1. `POST /security/collaboration/analyzedEmails/remediate` with `action: softDelete` and the `networkMessageId` and recipient list ([Graph](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-remediate?view=graph-rest-1.0)). Returns 202 and the action shows in the Defender action centre. 2. Block the sender in the Tenant Allow/Block List (see notes). |
| Permissions | Graph app role `SecurityAnalyzedMessage.ReadWrite.All`. For sender block (later phase only): Exchange `Exchange.ManageAsApp` plus a supported Entra role ([Microsoft Learn](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2?view=exchange-ps)). |
| Rollback | Remediate again with `action: moveToInbox`. Remove the block entry. Soft delete is recoverable by the user and admin. |
| Notes | There's no public Graph API to create Tenant Allow/Block List entries. The documented path is `New-TenantAllowBlockListItems -ListType Sender -Block` in Exchange Online PowerShell ([Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-tenantallowblocklistitems?view=exchange-ps)). **Decision D2: manual in v1.** The approval card shows the sender and domain, a direct link to the Tenant Allow/Block List in the Defender portal, and the ready-to-paste command, for example `New-TenantAllowBlockListItems -ListType Sender -Block -Entries "bad@example.com" -ExpirationDate <date>`. Later phase options: (a) a small PowerShell function in a separate Function app using `Connect-ExchangeOnline -ManagedIdentity`, (b) Graph `threatSubmission` with `tenantAllowOrBlockListAction`, which is beta ([Graph beta](https://learn.microsoft.com/en-us/graph/api/resources/security-tenantalloworblocklistaction?view=graph-rest-beta)). The Exchange roles that support app-only access are broad (Exchange Administrator, Security Administrator and so on), which is another reason to keep this out of the main responder identity. |

### 6.6 Notify and approve in Teams

| | |
|---|---|
| Trigger | Called by other playbooks, and by `la-notify` for High and Medium incidents |
| Mode | Auto (notify) or wait (approve) |
| Actions | Post adaptive card with incident summary, enrichment, proposed action, Approve and Deny buttons, link to the incident |
| Permissions | Teams connector connection (service account, member of the SOC channel). Responder needs `GroupMember.Read.All` to check `SOAR-Approvers` membership. |
| Rollback | n/a |

## 7. Default quick-win automations

These ship **enabled in every client deployment**, ordered by value. "Enabled" means the automation rules and Logic Apps are deployed and switched on, with the responder in `DryRun` for at least the first week (section 9.3). After that each client moves to `ApprovalOnly`, and the actions marked Auto below move to `Enforce` once the pilot review signs them off.

Each quick win can be turned off per client in `clients/<name>/soar.config.json` (section 12).

### 7.0 Where the kit sits next to Defender AIR

Defender for Office 365 Plan 2 already does a lot for phishing. When a user reports a message with the built-in Report button, the "Email reported by user as malware or phish" alert launches an AIR playbook. It checks the threat type, sender, sending infrastructure, other copies and similar-message clusters, resolves many reports automatically, and recommends actions such as soft deleting the cluster ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/air-examples)). Those soft delete actions wait in the Action center for someone with the Search and Purge role to approve ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/air-view-investigation-results)). AIR can also send the reporter an automatic result email ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/air-user-automatic-feedback-response)).

AIR leaves gaps that matter for a small client:

- **Approvals sit in the Action center.** Nobody at a small client watches it. The kit pushes the decision into Teams.
- **Users who clicked get no action.** For "a user clicked a malicious URL", AIR has "no specific pending actions" and suggests investigating the user ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/air-remediation-actions)). The kit acts on the user.
- **Forwarding rules are flagged, not removed.** Same page: AIR recommends removing the rule. The kit can do it with approval.
- **No incident write-back or audit in Sentinel** in the form the client's runbook needs.

So the kit **doesn't re-investigate what AIR already investigated**. It reads AIR's verdicts and the Defender email tables, and adds the click follow-up, Teams approval, write-back and audit. Where AIR already has a pending soft delete for the same cluster, the kit's Teams card says so and links to it rather than creating a second remediation. **To verify** whether AIR pending actions can be read and approved through an API; if not, the kit runs its own Graph remediation and leaves the AIR action for AIR to close.

Without Defender for Office 365 Plan 2 there's no AIR for email. The kit then does the whole phishing flow itself, using whatever email data the client's licence exposes. **To verify** which `Email*` Advanced Hunting tables are available with Plan 1 only.

### 7.1 Phishing response (highest value)

Justin rates phishing as the biggest win: it comes up often and the response is mostly mechanical. This is the flagship quick win.

**Triggers**

- User-reported messages: the "Email reported by user as malware or phish" alert (Report button in Outlook, or the client's configured user reported settings).
- Defender for Office 365 alerts: phishing or malware delivered, malicious URL clicks, messages removed after delivery (ZAP), and campaign alerts.
- Automation rule `la-respond-email` (section 5.1), matched on product and alert title. The responder decides the rest.

**Flow**

1. **Collect the message.** From the alert evidence take the `NetworkMessageId`, sender, recipient and subject.
2. **Enrich** (all Microsoft data, section 5.4), through `runHuntingQuery`:
   - `EmailEvents`: sender address and domain, sender IP, authentication results (SPF, DKIM, DMARC), delivery action and location, `ThreatTypes`, `DetectionMethods`.
   - `EmailUrlInfo` and `EmailAttachmentInfo`: URLs, domains, file names, hashes, and their threat verdicts. Detonation results come through Defender's own verdicts (Safe Links and Safe Attachments), not our own sandboxing.
   - `ThreatIntelIndicators`: matches on sender domain, sender IP, URL domains and attachment hashes.
   - The AIR investigation for the reported message, if one exists, and its verdict.
3. **Find every copy.** Query `EmailEvents` for the same `NetworkMessageId`, and for "near copies" (same sender and subject, or a URL domain or attachment hash in common) across the last 7 days. Exclude anything already removed, using `EmailPostDeliveryEvents` to spot ZAP and manual removals.
4. **Decide:**
   - **Malicious verdict from Defender** (Phish, Malware or high confidence phish in `ThreatTypes`, or AIR verdict malicious): **auto soft delete** the message and its copies with the same sender and subject, with Graph `analyzedEmails/remediate`, `action: softDelete` ([Graph](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-remediate?view=graph-rest-1.0)). Recoverable, low risk. A near copy that only shares a URL domain or an attachment doesn't inherit the verdict and is **approval-gated**, unless Defender judged it malicious too: the attacker chooses what a phish links to, and could otherwise choose whose mail goes.
   - **Suspicious but not confirmed** (user reported, TI match, failed authentication, but no malicious Defender verdict): **approval-gated** soft delete via Teams.
   - **Clean** (AIR or Defender verdict clean, no TI match, authentication passes, no clicks on flagged URLs): tag `soar-clean`, add the evidence comment and **close as false positive** (classification: False Positive, or Benign Positive for a legitimate bulk sender). In `ApprovalOnly` mode, the close itself is a one-click card instead.
5. **Check who clicked.** Query `UrlClickEvents` for every URL in the message (and the near copies) since delivery: who clicked, when, the action (allowed, blocked, clicked through a warning) and the device. Join `DeviceNetworkEvents` where MDE is present for clicks outside Safe Links.
6. **Escalate users who clicked a malicious or suspicious URL, or opened a flagged attachment.** An attachment counts when Defender or threat intelligence flagged it, and as opened when a device has had the file in that user's session (`DeviceFileEvents`, `DeviceProcessEvents`; Defender for Endpoint Plan 2). The card also names the devices. **All approval-gated**, one card per user:
   - Revoke sign-in sessions (`revokeSignInSessions`).
   - Confirm compromised in ID Protection, which drives the client's risk-based Conditional Access to force a secure password change (Entra ID P2).
   - Where the client has no risk-based policy, require a password change at next sign-in (`passwordProfile.forceChangePasswordNextSignIn`; **to verify** the least-privilege app permission and its limits on admin accounts).
   - If they entered credentials, the card recommends checking recent sign-ins and inbox rules, and links to quick win 7.6.
7. **Block (manual, decision D2).** The card shows the sender address and domain with a one-click link to the Tenant Allow/Block List in the Defender portal, plus the exact PowerShell line for anyone who prefers it. URL and file indicators can be auto-blocked through quick win 7.4's indicator path when Defender's verdict is malicious.
8. **Notify the reporter (optional, off by default).** Defender's own automatic feedback email covers this where AIR runs. The kit only sends its own note when AIR doesn't run (for example, no Plan 2). **To verify** a send path that doesn't need broad `Mail.Send`; likely a dedicated mailbox restricted with RBAC for Applications.
9. **Teams card summary.** One card per incident: verdict, sender, URLs, attachments, copies found and removed, who clicked, pending approvals, and buttons.
10. **Write back and audit.** Incident comment, tags, `SoarAudit_CL` rows.

| | |
|---|---|
| Value | Very high. Frequent, and removal plus click follow-up is where small clients usually fall short. |
| Risk | Low for soft delete (recoverable by moving back to the inbox). Medium for user escalation, which is why it's approval-gated. |
| Auto vs approval | Auto: soft delete on Defender malicious verdict, close when clean. Approval: soft delete on suspicious, all user escalation. Manual: sender block. |
| Licence | Best with Defender for Office 365 Plan 2 (AIR, Threat Explorer data, `UrlClickEvents`). Entra ID P2 for confirm compromised. Plan 1 gives a reduced flow (**to verify**). |
| Permissions | Graph `ThreatHunting.Read.All`, `SecurityAnalyzedMessage.ReadWrite.All`, `User.RevokeSessions.All`, `IdentityRiskyUser.ReadWrite.All` |

### 7.2 Enrichment comment on every incident

| | |
|---|---|
| What | Every new incident gets one comment: user risk and roles, recent sign-in countries and IPs, device risk and exposure, `ThreatIntelIndicators` matches, related incidents. Microsoft data only (D6). |
| Value | High. Cuts the first 10 minutes of every investigation. |
| Risk | Very low. Read-only. |
| Mode | Auto |
| Licence | Works on any Sentinel plus Defender XDR tenant; fields fill in as licences allow (ID Protection needs Entra ID P2). |

### 7.3 Severity-based assign, tag and Teams notify

| | |
|---|---|
| What | Automation rules assign High to on-call and tag by severity and source. Teams card for High at any time and Medium in business hours. An incident that turns High later gets its card then, if it had none. |
| Value | High. Makes sure nothing High sits unseen. |
| Risk | Very low. |
| Mode | Auto |
| Licence | Sentinel only |

### 7.4 Malware on a device: scan, collect, then isolate

| | |
|---|---|
| What | On MDE malware or suspicious-activity alerts not already contained by AIR or attack disruption: quick AV scan and collect investigation package automatically; isolation and restrict app execution by approval. Malicious hashes from the alert can be added as Defender indicators automatically. Detail in section 6.3 and 6.4. |
| Value | High |
| Risk | Low for scan and collect. High for isolation, hence approval and the protected-device guard. |
| Mode | Auto (scan, collect, hash indicator on malicious verdict), Approval (isolate, restrict) |
| Licence | Defender for Endpoint Plan 2 (or Defender for Business; **to verify** API parity) |

### 7.5 Risky sign-in or impossible travel: revoke and confirm

| | |
|---|---|
| What | On Entra ID Protection or Defender for Cloud Apps risky sign-in, impossible travel and token anomaly alerts: enrichment, then revoke sessions and confirm compromised. Disable account as an extra approval option for High. Detail in section 6.2. |
| Value | High. Account takeover is the other incident type small clients see often. |
| Risk | Medium. A false positive locks a real user out of their sessions. |
| Mode | Approval (revoke and confirm, as one card). Option to move revoke to Auto for High-risk detections after the pilot. |
| Licence | Entra ID P2 for risk detections and confirm compromised. Defender for Cloud Apps for its anomaly alerts. |

### 7.6 New inbox rule or forwarding to an external address

| | |
|---|---|
| What | On Defender or Defender for Cloud Apps alerts for suspicious inbox rules, forwarding or manipulation (for example after a risky sign-in): list the user's rules, show the suspicious one on the card, and delete it on approval. The manager isn't told: mail could tip off an insider. |
| Value | High. Forwarding rules are the classic business email compromise foothold. |
| Risk | Low to medium. Deleting a legitimate rule annoys a user but is easy to recreate. |
| Mode | Approval (remove rule), Auto (notify) |
| How | Graph `DELETE /users/{id}/mailFolders/inbox/messageRules/{ruleId}` ([Graph](https://learn.microsoft.com/en-us/graph/api/messagerule-delete?view=graph-rest-1.0)). Needs `MailboxSettings.ReadWrite`, which is tenant-wide unless restricted, so limit it with Exchange RBAC for Applications if possible (**to verify**). Mailbox-level SMTP forwarding (`ForwardingSmtpAddress`) and rules hidden from Graph need Exchange PowerShell; those stay manual with the exact command on the card. |
| Licence | Defender for Office 365 or Defender for Cloud Apps for the alerts |

### 7.7 Break-glass account sign-in: page immediately

| | |
|---|---|
| What | Sentinel analytics rule on any sign-in by an account in `SOAR-Protected-Identities` tagged as break-glass. Creates a High incident, posts a priority Teams card and pages the MSP on-call: every priority card is also emailed to `onCall.emailTo`, over a connection of its own, even when the Teams post fails. Takes no action on the account. |
| Value | High. A break-glass sign-in is either an emergency or a serious compromise, and either way someone needs to know now. |
| Risk | None. Notify only. |
| Mode | Auto (notify only) |
| Licence | Sentinel with Entra sign-in logs connected |

### 7.8 Privileged role assigned outside PIM

| | |
|---|---|
| What | Sentinel analytics rule on Entra audit logs for direct (permanent) assignments to privileged roles, or activations not via PIM. High incident and Teams card. No automatic removal in v1. |
| Value | Medium to high. Catches persistence and admin mistakes. |
| Risk | None. Notify only. |
| Mode | Auto (notify only) |
| Licence | Sentinel with Entra audit logs. PIM needs Entra ID P2; without it, alert on any privileged role assignment. |

### 7.9 Risky OAuth app consent

| | |
|---|---|
| What | On Defender for Cloud Apps app governance or consent alerts, or a Sentinel rule on consent to apps with high-risk permissions (mail, files, offline access): card with the app, publisher, permissions and consenting users. Revoke the user's delegated grant on approval. |
| Value | Medium. Consent phishing is less common at small clients but nasty when it happens. |
| Risk | Medium. Revoking a legitimate app breaks something for users. |
| Mode | Approval |
| How | Graph `DELETE /oauth2PermissionGrants/{id}`, permission `DelegatedPermissionGrant.ReadWrite.All` ([Graph](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-delete?view=graph-rest-1.0)). Existing access tokens stay valid until they expire, so pair with revoke sessions for the affected users. Disabling the service principal is left manual. |
| Licence | Sentinel with Entra audit logs. App governance needs Defender for Cloud Apps (**to verify** current licensing). |

### 7.10 Noise reduction: known benign and duplicates

| | |
|---|---|
| What | Close incidents matching a per-client known-benign list (for example a scheduled vulnerability scanner or approved admin tool) as Benign Positive. Where the same alert fires repeatedly on the same entity within a window, comment and link to the original rather than notifying again. |
| Value | Medium. Saves time but only once the list is tuned. |
| Risk | Medium if over-broad, because it can hide a real incident. Every rule needs a named owner and a review date, and protected-identity incidents are never auto-closed. |
| Mode | Auto, but each new benign rule starts in DryRun (comment "would have closed") for two weeks. |
| Licence | Sentinel only. Defender XDR already correlates alerts into incidents, so this only covers what's left. **To verify** whether "merge" is available through the API for Defender-portal incidents; if not, the kit links rather than merges. |

### 7.11 Weekly automation health and summary report

| | |
|---|---|
| What | Timer-triggered Function every Monday 8:00am client local time. Posts a Teams card and emails a short report: incidents by severity, actions taken, approvals and timeouts, failures, skipped-protected count, mean time to contain, rules still in DryRun, data connectors and automation rules that are failing (from `SentinelHealth`), Teams cards that couldn't be posted, known-benign rules past their review date or within 14 days of it, and the kit's Defender blocks that end this week. |
| Value | Medium. Proves the kit works and catches silent breakage. |
| Risk | None |
| Mode | Auto |
| Licence | None beyond the kit |

### Considered and not in the default set

- **MFA fatigue or suspicious MFA prompts.** Worth having, but the detection names and signals differ by licence (ID Protection risk detections, users reporting suspicious activity). Ships disabled with a template; enable per client once the alert names are confirmed. **To verify** the current detection names. Response would match 7.5.

## 8. Identity and permissions matrix

Principle: separate identities by blast radius. A bug in the notifier can't disable a user.

| Identity | Type | Where | Permissions | Why |
|---|---|---|---|---|
| `la-soar` Logic App Standard | System-assigned MI | Client sub | **Microsoft Sentinel Responder** on the workspace ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/authenticate-playbooks-to-sentinel)); Entra app role `Responder.Invoke` on the Function app registration | Read incident from trigger, call the Function |
| Sentinel service | Microsoft-managed | Client tenant | **Microsoft Sentinel Automation Contributor** on `rg-soar-prod` | Lets automation rules run the playbooks ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/create-manage-use-automation-rules)) |
| `id-soar-responder` | User-assigned MI | Client sub | Graph: `User.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `ThreatHunting.Read.All` (Advanced Hunting, including email and click tables), `User.RevokeSessions.All`, `User.EnableDisableAccount.All`, `IdentityRiskyUser.ReadWrite.All`, `IdentityRiskEvent.Read.All` (risk detections), `SecurityAnalyzedMessage.ReadWrite.All`, `MailboxSettings.ReadWrite` (quick win 7.6, scoped with RBAC for Applications where possible), `DelegatedPermissionGrant.ReadWrite.All` (quick win 7.9). Each Graph role is only granted if the client's config enables the quick win that needs it. WindowsDefenderATP: `Machine.Read.All`, `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution`, `Ti.ReadWrite.All`. Azure: Microsoft Sentinel Responder on workspace, Log Analytics Reader on workspace (KQL on `ThreatIntelIndicators`, `ThreatIntelObjects`, `SigninLogs` and audit tables), Monitoring Metrics Publisher on the audit DCR, Key Vault Secrets User on the vault, Storage Table Data Contributor on the state account | All response actions |
| `id-soar-exo` (optional, later phase, D2) | User-assigned MI | Client sub | `Exchange.ManageAsApp` plus the narrowest Exchange role that allows TABL changes (**to verify**) | Sender block only |
| `la-approval` Teams connection | Licensed service account `svc-soar-teams` | Client tenant | Member of the SOC Teams channel only. No admin roles. Excluded from automation (section 9). | Post approval cards |
| `gh-deploy-<client>` | App registration with GitHub OIDC federated credential, one per client | That client's tenant | Contributor on `rg-soar-prod`; Microsoft Sentinel Contributor on the workspace; Role Based Access Control Administrator on `rg-soar-prod` with a condition limiting it to the roles above (**to verify** condition syntax for these roles) | CI/CD deploy, no secrets |
| MSP engineers | Azure Lighthouse delegation | MSP tenant | See section 13.3 | Operate and support |

Notes:

- Graph and WindowsDefenderATP app roles are assigned to the managed identity's service principal through `appRoleAssignments` (scripted, since Bicep's Graph extension support for app role assignments on managed identities needs checking; **to verify** the Microsoft Graph Bicep extension covers this).
- `User.EnableDisableAccount.All` alone can't disable accounts holding privileged admin roles; that needs higher privilege. We don't grant it. That platform limit is a second layer under our own protected-identity check. **To verify** the exact behaviour for app-only calls against the [user update permissions notes](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0).
- If the client enables Defender XDR Unified RBAC, check that app-only tokens for the WindowsDefenderATP API still honour device group scoping. **To verify.**

## 9. Security design

### 9.1 Least privilege and secrets

- Managed identities everywhere. No client secrets, certificates or passwords in code, config or pipelines.
- Key Vault (RBAC mode, purge protection on) holds only what can't be a managed identity: for example, an optional TI provider API key. The Function reads it through Key Vault references in app settings.
- Function app: HTTPS only, TLS 1.2 minimum, FTP and basic publishing credentials disabled, Easy Auth required on all HTTP triggers, with the caller checked again in code (section 10.4).
- Storage: shared key access disabled, Function uses identity-based connections.
- Public network access is off for the Function app, storage, Key Vault and telemetry. Network design, egress control and platform controls are in section 10.

### 9.2 Protected identities and devices (break-glass rules)

Automation must never act on these. The guard runs inside every action, not just at the orchestration start, so a new action can't skip it.

A user is protected if **any** of these are true:

- Member (direct or transitive) of the Entra group `SOAR-Protected-Identities` (break-glass accounts, MSP admin accounts, service accounts such as `svc-soar-teams`).
- Holds any active or eligible directory role on the protected roles list (Global Administrator, Privileged Role Administrator, Security Administrator, Exchange Administrator and so on). Checked live through Graph, not cached for more than 5 minutes.
- UPN matches a configured pattern, for example `breakglass*@` or `*-admin@`.

A device is protected if it has the MDE tag `soar-no-isolate`, sits in a protected device group (domain controllers, servers running business-critical apps), or is on the configured list.

When a protected target is hit, the responder skips the action, tags the incident `soar-skipped:protected`, and posts a card to the priority channel, whatever the incident's severity, so a human looks immediately. The same card lists anything else that run didn't do: actions that failed, targets that couldn't be checked and approvals nobody decided on. Without a protected target it goes to the priority channel only for a High incident. An incident that keeps gaining alerts gets the card once, not once per alert.

Match these in Defender XDR attack disruption exclusions too, so Microsoft's automation also leaves break-glass accounts alone ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption-exclusions)). Microsoft recommends against broad exclusions, so we keep the list short: break-glass accounts and named critical servers only.

### 9.3 Kill switch

Three levels, fastest first:

1. **App setting** `Soar__Mode` = `Enforce` | `ApprovalOnly` | `DryRun` | `Off`. `DryRun` does enrichment and write-back but calls no response APIs. Changing it restarts the app within seconds. A per-action switch also exists, for example `Soar__Actions__IsolateDevice__Enabled=false`.
2. **Disable the automation rules** (one command in the runbook, or Bicep with `enabled: false`).
3. **Disable the Logic Apps.**

A deployment replaces every app setting, so it could undo level 1. Three things stop that: the switch leaves a marker (`SOAR_KILL_SWITCH`) that `deploy-client.yml` checks before it starts and around each Bicep pass; `Set-KillSwitch.ps1` holds the setting until no deployment is running; and the button has its own runner (section 10.7).

New deployments go to production in `DryRun` for at least a week before `ApprovalOnly`.

### 9.4 Idempotency and loops

- Idempotency key: `sha256(incidentArmId + actionName + targetId)`, stored in Table Storage with the result. A repeat call (Logic App retry, incident update re-trigger) returns the stored result and does nothing.
- Done isn't always for good. Actions that act once (revoke sessions, scan, collect a package) count as done for 4 hours, and ones somebody can reverse by hand (isolate, restrict, disable, confirm compromised, force a password change) for 24. The rest have no limit. Email removal includes the recipients in the key, and a severity change the severity.
- Before running, an action is claimed with a 10-minute lease, so two playbooks that reach it at the same moment run it once. Asking approvers is claimed the same way when a run is planned.
- Durable orchestration instance ID = incident ARM ID + playbook type + the alerts the run is about, so the same alerts can't start two orchestrations of the same type.
- Before calling Defender, check for an existing pending machine action of the same type on the device.
- The responder's own incident updates are tagged, but no automation rule skips an incident because of that: one the kit has worked on is one to look at again when it changes. A rule on the "incident updated" trigger can't loop as long as it needs a change that neither it nor the kit's write-back makes. The two kinds there are need an alert to be added, or the severity to change to High.

### 9.5 Audit logging

Each action writes one row to a custom table `SoarAudit_CL` in the client's Sentinel workspace through the Logs Ingestion API and a DCR:

`TimeGenerated, IncidentId, Playbook, Action, Target, Mode, Decision, ApprovedBy, Result, ErrorCode, CorrelationId, IdempotencyKey, DurationMs, GitSha`

The same correlation ID flows into Application Insights traces, so a failed action can be traced end to end. Also keep Entra audit logs and Defender action centre history as independent records of what the identity did.

A Sentinel analytics rule on `SoarAudit_CL` alerts on: any action against a protected target (should be zero), more than N disables and isolations, together, in the last hour (runaway automation, looked at every 15 minutes), and failures.

### 9.6 Input handling

- Incident payloads are untrusted input. Validate entity formats (UPN, GUID, machine ID, IP, hash) before use.
- Never build KQL by string concatenation with entity values. Use parameterised queries or strict validation.
- Cap fan-out: a single incident can act on at most 5 users, 10 devices and 20 indicators. Beyond that, require approval regardless of type.

## 10. Network isolation and hardening

Managed identities remove secrets, but on their own they don't stop the responder being reached from the internet, or stop it talking to anything it likes. This section locks the network down. It applies to every client deployment. Each client picks one of two tiers in `clients/<name>/soar.config.json` (`network.tier`):

- **standard**: VNet integration, private endpoints for everything that supports them, NSGs and a NAT gateway for egress.
- **strict**: everything in standard, plus Azure Firewall with an FQDN allowlist so the responder can only reach the Microsoft APIs it needs.

### 10.1 What changes from the earlier design

| Area | Before (v0.3) | Now (v0.4) |
|---|---|---|
| Function app inbound | Public endpoint, Easy Auth | **Public network access disabled.** Inbound only through a private endpoint. |
| Thin Logic Apps | Consumption | **Logic App Standard** (one app, one workflow per playbook type), because Consumption can't reach a private endpoint (10.3) |
| Function outbound | Default Azure outbound | VNet integration, all traffic routed through the VNet, out via NAT gateway (standard) or Azure Firewall (strict) |
| Storage, Key Vault | Public endpoint, RBAC | Private endpoints, public access off |
| Telemetry | App Insights into the client's Sentinel workspace | App Insights into a small dedicated workspace reached through Azure Monitor Private Link (10.6) |
| Deployment | Self-hosted runner anywhere | Self-hosted runner **inside the client's SOAR VNet** (10.7) |

### 10.2 Network layout

One VNet per client, in the client's subscription, in the same region as the Sentinel workspace. Nothing is peered to other clients.

| Subnet | Size | Holds |
|---|---|---|
| `snet-func-integration` | /26 (minimum /27) | Function app VNet integration. Delegated to `Microsoft.App/environments`; can't hold private endpoints or be shared ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to)) |
| `snet-logic-integration` | /26 | Logic App Standard VNet integration, delegated to `Microsoft.Web/serverFarms`. Microsoft suggests /26 ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/secure-single-tenant-workflow-virtual-network-private-endpoint)) |
| `snet-private-endpoints` | /27 | Private endpoints for the Function app, Logic App, storage, Key Vault and AMPLS |
| `snet-runner` | /28 | Self-hosted runner for deployments |
| `AzureFirewallSubnet` and `AzureFirewallManagementSubnet` | /26 each | Strict tier only (Azure Firewall Basic needs both) |

```mermaid
flowchart TB
    subgraph MS["Microsoft services (public, Microsoft-operated)"]
        SENT[Sentinel / Defender portal<br/>automation rules]
        CONN[Managed connectors<br/>Sentinel, Teams]
        APIS[graph.microsoft.com<br/>api.security.microsoft.com<br/>login.microsoftonline.com<br/>management.azure.com]
    end

    subgraph VNET["Client SOAR VNet (one per client, not peered to other clients)"]
        subgraph SLI["snet-logic-integration"]
            LAOUT[Logic App Standard<br/>outbound]
        end
        subgraph SFI["snet-func-integration"]
            FNOUT[Function app outbound<br/>route all]
        end
        subgraph SPE["snet-private-endpoints"]
            PEFN[PE: Function app]
            PELA[PE: Logic App]
            PEST[PE: Storage blob/queue/table/file]
            PEKV[PE: Key Vault]
            PEAM[PE: AMPLS]
        end
        subgraph SRUN["snet-runner"]
            RUN[Self-hosted runner]
        end
        subgraph SFW["AzureFirewallSubnet (strict only)"]
            FW[Azure Firewall Basic<br/>FQDN allowlist]
        end
        NAT[NAT gateway<br/>standard tier]
        DNS[(Private DNS zones)]
    end

    SENT -->|"HTTPS to Logic App public endpoint,<br/>access restriction: AzureSentinel tag"| LAIN[Logic App Standard inbound]
    CONN <-->|"connector traffic,<br/>to verify"| LAIN
    LAIN --- LAOUT
    LAOUT -->|private, Entra token| PEFN
    PEFN --> FNOUT
    FNOUT --> PEST
    FNOUT --> PEKV
    FNOUT --> PEAM
    FNOUT -->|standard| NAT --> APIS
    FNOUT -->|strict, UDR 0.0.0.0/0| FW --> APIS
    RUN -->|deploy| PEFN
    RUN -->|deploy| PELA
    RUN --> PEST
    PEFN -.-> DNS
```

### 10.3 How Sentinel reaches the Function privately

**Consumption Logic Apps can't do it.** They run in shared multi-tenant infrastructure, don't support VNet integration, and can't reach a private endpoint ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/enterprise-integration/create-integration-account)). With the Function app private-only, a Consumption Logic App has no path to it.

**Logic App Standard can.** It supports VNet integration for outbound traffic and private endpoints for inbound ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/secure-single-tenant-workflow-virtual-network-private-endpoint)), and Microsoft recommends Standard for playbooks that need to reach resources in a VNet ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/create-playbooks)). Sentinel supports Standard playbooks with three differences: no playbook templates, stateful workflows only, and, with private endpoints, an access restriction rule allowing the `AzureSentinel` service tag, without which runs fail ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/logic-apps-playbooks), [Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/define-playbook-access-restrictions)). None of those hurt us: our workflows are templated in Bicep anyway, and they're tiny and stateful.

**Design:**

- One Logic App Standard (WS1, Workflow Service Plan) per client, holding all the thin workflows (`respond-user`, `respond-device`, `respond-email`, `respond-ioc`, `notify`, `approval`) as separate stateful workflows. Automation rules still pick a workflow by name.
- **Outbound:** VNet integration with all outbound traffic routed through the VNet. The HTTP action calls the Function app's private endpoint, using the Logic App's managed identity for the Entra token.
- **Inbound:** a private endpoint for anything inside the VNet, plus the public endpoint restricted by access restriction rules to the `AzureSentinel` service tag. This is the one place the design can't be fully private: Sentinel calls the trigger from Microsoft's own service, not from the client's VNet.
- **Teams approval workflow:** the Teams connector is an Azure-hosted managed connector, and "post adaptive card and wait for a response" calls back into the workflow. The access restriction rules will probably also need the `AzureConnectors` service tag for the callback, and outbound access to the managed API endpoints. **To verify** in the dev tenant before release.
- The Logic App's own storage account also gets private endpoints (blob, queue, table, file) and public access off, following Microsoft's private storage guide ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/deploy-single-tenant-logic-apps-private-storage-account)). Ports 443 and 445 to storage, and 20000 to 30000 between nodes, must stay open inside the subnet.

**Trade-offs:**

| | Logic App Standard (chosen) | Consumption + public Function locked to `LogicApps` service tag |
|---|---|---|
| Function inbound | Private endpoint only | Public, IP-restricted to a shared Microsoft service tag that every Azure customer's Logic Apps also use |
| Real control | Network plus Entra token | Entra token only (the service tag adds little) |
| Cost | WS1 is roughly US$175 a month at Microsoft's example rates ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-pricing)) | Cents a month |
| Ops | One more resource to run, and more networking to get right | Simple |

The Consumption option stays in the kit as `network.tier: none` for test and demo use only. It isn't offered to clients.

### 10.4 Function app

Flex Consumption supports VNet integration, inbound private endpoints and secured storage with managed identity connections, and Microsoft recommends it over the legacy Consumption plan for exactly this reason ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-functions/functions-networking-options), [Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-functions/configure-networking-how-to?tabs=portal)).

Inbound:

- `publicNetworkAccess: Disabled`. Inbound only through the private endpoint in `snet-private-endpoints`. Microsoft's description: denying public network access "blocks all incoming traffic except that comes from private endpoints" ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-functions/functions-create-vnet)).
- The SCM (deployment) endpoint is not public either. **To verify** how Flex Consumption handles SCM access restrictions; the runner in 10.7 deploys over the private path regardless.
- HTTPS only, minimum TLS 1.2 (1.3 where the platform setting allows), FTP disabled, basic authentication publishing credentials disabled for both FTP and SCM.

Authentication on every HTTP trigger:

1. **Easy Auth (App Service Authentication) with Entra ID**, unauthenticated requests rejected with 401. Configured with:
   - the Function's own app registration as the audience;
   - **allowed client applications** set to the Logic App's managed identity application ID only;
   - **allowed identities** set to the Logic App managed identity's object ID;
   - tenant restricted to the client's tenant.
2. **Check again in code.** A middleware reads the validated claims Easy Auth passes through and rejects anything where `tid` isn't the client tenant, `azp` or `appid` isn't on the allowed list, or the `roles` claim lacks `Responder.Invoke`. Belt and braces, in case Easy Auth is ever misconfigured.
3. **No function keys as the only control.** Triggers use `AuthorizationLevel.Anonymous` at the Functions layer because Easy Auth and the code check do the work; keys aren't distributed. **To verify** whether also requiring a function key adds anything once the endpoint is private, or just adds a secret to manage.
4. The approval callback endpoint uses the same rules. The Durable Functions built-in HTTP management APIs are not exposed; the orchestration is started and signalled only through our own authenticated triggers.

Outbound:

- VNet integration on `snet-func-integration`. With Flex Consumption, VNet integration routes all outbound traffic through the VNet ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-functions/functions-create-vnet)).
- Storage uses identity-based connections (`AzureWebJobsStorage__accountName`), shared key access disabled.
- Community write-ups report deployment gotchas with Flex Consumption and fully locked storage, for example the deployment package path not egressing through VNet integration ([GenioCT](https://genioct.be/en/blog/azure-functions-flex-consumption-locked-storage-gotchas/)). **To verify** in the dev tenant; the fallback is a storage service endpoint on the integration subnet with `defaultAction: Deny`, which still keeps the account off the public internet.

### 10.5 Egress control

The responder needs only a handful of Microsoft endpoints:

| FQDN | Why |
|---|---|
| `login.microsoftonline.com` | Entra tokens (managed identity token requests themselves go through the platform's local endpoint, but SDKs may still call discovery endpoints) |
| `graph.microsoft.com` | Users, risky users, email remediation, Advanced Hunting |
| `api.security.microsoft.com` (and any regional variant the client's tenant uses; **to verify**) | Defender for Endpoint machine actions and indicators |
| `management.azure.com` | Sentinel incidents, comments, tags |
| `<dce>.<region>.ingest.monitor.azure.com` | Audit rows through the data collection endpoint, via AMPLS private endpoint where possible |

Everything else (storage, Key Vault, telemetry) goes over private endpoints and never leaves the VNet.

**Standard tier:** NAT gateway on the integration subnets for a fixed outbound IP, and NSGs:

- Outbound allow 443 to service tags where one covers the target: `AzureActiveDirectory` (documented as including sign-in and Microsoft Graph), `AzureResourceManager` and `AzureMonitor` ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview)).
- Outbound allow 443 to `Internet` for the rest, mainly the Defender for Endpoint API. NSGs work on IPs and tags, not FQDNs, so this is the honest limit of the standard tier.
- Outbound deny all other ports. Inbound deny all except from within the VNet.
- **To verify:** whether any service tag covers `api.security.microsoft.com`. The `MicrosoftDefenderForEndpoint` tag is documented as "Defender for Endpoint core services" for devices onboarded with streamlined connectivity, which may not include the API.

**Strict tier:** adds Azure Firewall Basic. A route table on both integration subnets sends `0.0.0.0/0` to the firewall. Application rules allow only the FQDNs above on 443; network rules allow nothing else; everything is logged to the Sentinel workspace. Firewall Basic supports FQDN application rules but not TLS inspection or IDPS, which this traffic doesn't need. **To verify** Firewall Basic throughput and feature limits for the region.

New VNets increasingly have no default outbound internet access, so the NAT gateway (or firewall) is also what makes egress work at all. **To verify** current default outbound access behaviour when building.

### 10.6 Storage, Key Vault and telemetry

- **Storage** (Function and Logic App accounts): private endpoints for blob, queue, table and file, `publicNetworkAccess: Disabled`, shared key access off, minimum TLS 1.2, soft delete on.
- **Key Vault:** private endpoint, public access off, RBAC authorisation mode, soft delete and **purge protection on**. Only the responder identity has Key Vault Secrets User; humans get access through PIM (10.9).
- **Private DNS zones** linked to the SOAR VNet: `privatelink.azurewebsites.net` (Function and Logic App), `privatelink.blob.core.windows.net`, `privatelink.queue.core.windows.net`, `privatelink.table.core.windows.net`, `privatelink.file.core.windows.net`, `privatelink.vaultcore.azure.net`, and the Azure Monitor zones (`privatelink.monitor.azure.com`, `privatelink.oms.opinsights.azure.com`, `privatelink.ods.opinsights.azure.com`, `privatelink.agentsvc.azure-automation.net`). Zones live in the client's SOAR resource group. If the client already runs central private DNS, link to theirs instead (onboarding question).
- **Application Insights and Log Analytics through AMPLS.** An Azure Monitor Private Link Scope with a private endpoint in the SOAR VNet. App Insights sends to a small dedicated Log Analytics workspace (`law-soar-telemetry`) with public ingestion and query turned off. Ingestion and query access modes are set to `PrivateOnly` so the VNet can only reach resources in the scope ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/private-link-configure)).
- **The client's Sentinel workspace is not made private.** Its public access settings serve every other connector and the analysts' browsers; changing them is out of scope and would break things. The audit DCE and the Sentinel workspace are added to the AMPLS so the responder reaches them privately, but their own public access settings stay as the client has them. Microsoft notes that Log Analytics ingestion uses resource-specific endpoints that don't follow AMPLS access modes, so the firewall or NSG blocks public ingestion endpoints from the VNet ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/private-link-design)). **To verify** that adding the client's Sentinel workspace to our AMPLS has no side effects for other VNets, since AMPLS changes DNS for the whole VNet it's linked to.

### 10.7 Deployment over the private path

With public access off, a runner on the internet can't deploy. Each client gets its own runner inside that client's SOAR VNet (`snet-runner`):

- A small Linux VM or a Container Apps job registered to this repo as a self-hosted runner with `--no-default-labels` and only the labels `soar-deploy`, `<client>` and `<environment>`. Jobs target it with `runs-on: [soar-deploy, <client>, <environment>]`, so a job for one client environment can only run on that environment's runner, inside its network, and no CI job (which never asks for those labels) can land on it. Pilot and prod have separate VNets, so the environment matters as much as the client.
- The same VM registers a second runner, `[soar-killswitch, <client>, <environment>]`, only for the kill switch. A runner does one job at a time, and the button mustn't wait for a deployment.
- The runner VM has no public IP, egresses through the same NAT gateway or firewall (add `github.com`, `*.actions.githubusercontent.com` and the GitHub release asset hosts to the strict allowlist), and is reached for maintenance with Azure Bastion on demand or Run Command, never SSH from the internet.
- The runner signs in with the client's `gh-deploy-<client>` identity through GitHub OIDC. It holds no credentials at rest.
- Not chosen: temporarily enabling public access during deployment. It's simpler but opens exactly the window this section exists to close.

### 10.8 Platform controls

**Defender for Cloud.** Enable on the SOAR subscription or resource group scope, as the client's licensing allows: Defender for App Service (covers the Function and Logic App; **to verify** coverage of Flex Consumption and Logic App Standard), Defender for Storage, Defender for Key Vault and Defender for Resource Manager. Alerts flow to Defender XDR, and so to Sentinel. **To verify** current per-resource pricing.

**Azure Policy**, assigned at the SOAR resource group, deny effect unless noted:

- Function apps, Logic Apps, storage and Key Vault must have public network access disabled (the Logic App is exempted for the Sentinel access restriction pattern).
- HTTPS only, minimum TLS 1.2, FTP disabled, basic auth publishing disabled.
- Key Vault must use RBAC and have purge protection.
- Storage must disallow shared key access and public blob access.
- Diagnostic settings to the Sentinel workspace (deployIfNotExists).
- Allowed locations limited to the client's region.
- Use built-in definitions where they exist; **to verify** current built-in names and which support deny for Flex Consumption.

**Resource locks.** `CanNotDelete` on the SOAR resource group and the VNet. The deploy pipeline doesn't remove locks; deleting resources is a manual, PIM-gated job.

**Diagnostic settings to Sentinel** for: the Function app, Logic App (workflow runtime logs), Key Vault (audit events), storage (read, write, delete), NSGs and VNet flow logs, Azure Firewall (strict tier), and Azure activity log for the subscription. An alert goes to on-call when a lock is removed. *Not built (v0.7):* alerts on Key Vault access by anything other than the responder identity, on changes to network settings or Easy Auth config outside a deployment, and on role assignments in the SOAR resource group (deviation V13).

### 10.9 Identities and human access

**Separate deploy and runtime identities.**

| Identity | Can | Can't |
|---|---|---|
| `id-soar-responder` (runtime, managed identity) | Call Graph, Defender and Sentinel per section 8; read Key Vault; write state and audit | Any Azure control-plane write outside Sentinel incidents; change its own permissions |
| `gh-deploy-<client>` (deploy, app registration with GitHub OIDC) | Deploy resources in the SOAR resource group, assign the listed Azure roles | Any Graph or Defender API role; read Key Vault secrets |
| Client admin, through PIM | Grant Graph and Defender app roles (`Grant-AppRoles.ps1`) | Standing access |

Change from the earlier design: the pipeline no longer grants Graph app roles itself, because that needs `AppRoleAssignment.ReadWrite.All`, one of the most powerful permissions in Entra. A client admin runs `Grant-AppRoles.ps1` through PIM at onboarding and whenever permissions change. The pipeline only reads the current grants and fails if they drift from what the release expects.

**PIM for humans.** No standing access for anyone to the SOAR resource group, Key Vault or the client's Entra roles. Provider engineers use Azure Lighthouse eligible authorisations, which use PIM and need a Microsoft Entra ID Governance licence in the managing (provider) tenant ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/lighthouse/how-to/create-eligible-authorizations)); client admins use Entra PIM. Activation needs MFA and a justification, both logged.

**Conditional Access for workload identities.** CA can target single-tenant service principals registered in the client's tenant, so it covers `gh-deploy-<client>`. Policy: block the deploy service principal from anywhere except the runner's fixed egress IP (the NAT gateway or firewall public IP, defined as a named location), and block on service principal risk. This needs Microsoft Entra Workload ID Premium, a standalone licence at US$3 per workload identity per month; one licence in the tenant unlocks the features ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-faqs), [Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity)). The service principal must be assigned to the policy directly; group membership doesn't apply.

**Managed identities can't be targeted by Conditional Access.** Microsoft is explicit: "Managed identities aren't covered by policy" ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity)), and ID Protection doesn't score them either. For `id-soar-responder` the controls are the ones in this section and section 9: no inbound internet path, restricted egress, least-privilege app roles, the protected-identity guard, the kill switch and audit. Managed identities can be included in access reviews (Workload ID Premium plus Entra ID P2 for reviewers), which the kit recommends quarterly.

### 10.10 Tier summary

| Control | standard | strict |
|---|---|---|
| Function: public access off, private endpoint, Easy Auth plus code claim check | Yes | Yes |
| Logic App Standard with VNet integration, `AzureSentinel` access restriction | Yes | Yes |
| Storage, Key Vault, AMPLS private endpoints, public access off | Yes | Yes |
| NSGs (port and service tag restrictions) | Yes | Yes |
| NAT gateway egress | Yes | Not needed (firewall provides egress) |
| Azure Firewall FQDN allowlist | No | Yes |
| Runner inside VNet | Yes | Yes |
| Policy, locks, diagnostics, Defender for Cloud, PIM | Yes | Yes |
| CA for workload identities on deploy SP | Recommended (licence) | Required |

## 11. C# code design

### 11.1 Stack

- .NET isolated worker on Azure Functions Flex Consumption. Built on .NET 10 (LTS). **To verify** that Flex Consumption runs .NET 10 isolated in the client's region.
- Durable Functions (isolated) for orchestrations. **To verify** Durable Functions storage provider support on Flex Consumption before committing.
- Graph through a typed `HttpClient` rather than the `Microsoft.Graph` SDK: the kit calls about ten endpoints, and plain requests are easier to test exactly and keep the package small.
- Typed `HttpClient` for Graph, the Defender for Endpoint API and Sentinel ARM calls, with `Microsoft.Extensions.Http.Resilience` (Polly v8). 429 is retried for every method, honouring `Retry-After`. 5xx, timeouts and network errors are retried for GET only, so a POST such as `isolate` is never sent twice.
- `Azure.Identity`: `DefaultAzureCredential` for local dev; in Azure, configure it to use the user-assigned MI (`ManagedIdentityCredential` with the client ID) so it can't silently fall back to another credential.
- `Azure.Monitor.Query` for KQL, `Azure.Monitor.Ingestion` for audit rows, `Azure.Data.Tables` for idempotency.
- Tests: xUnit v3 on Microsoft.Testing.Platform, NSubstitute, `FakeTimeProvider`.

### 11.2 Project structure

As built (v0.5). Items marked *planned* don't exist yet.

```
SentinelSoarKit.slnx
src/
  Soar.Core/                      No Azure Functions dependency
    Actions/IResponseAction.cs    Interface and ActionCatalog
    Actions/ResponseActionBase.cs Shared pipeline (11.3)
    Actions/Users/                Revoke sessions, disable user, confirm compromised
    Actions/Devices/              Isolate, AV scan, collect package
    Actions/Indicators/           Block indicator
    Actions/Email/                Soft delete email
    Guards/                       Protected identity, protected device, allowlist
    Decisions/DecisionEngine.cs   Rules: auto, approval or skip
    Approvals/                    Approver checks, approval request and decision
    Parsing/                      Sentinel incident trigger payload to IncidentContext
    Validation/                   Entity format checks (9.6)
    Security/CallerAuthorizer.cs  Code-level caller check behind Easy Auth (10.4)
    Workflow/                     IncidentWorkflow (orchestration logic) and WorkflowServices (activity bodies)
    Reporting/                    Incident comment and tags (5.6)
    State/, Audit/                Idempotency and audit abstractions
    Model/, Options/
    Enrichment/                   Threat intel, users, sign-ins, devices, related incidents, email copies and clicks,
                                  inbox rules, OAuth grants, protected identities (5.4, 7.x)
    Cards/                        Adaptive Cards for approval, notify and the weekly report (untrusted text in TextRuns)
    Queries/, Reports/            KQL builders and the weekly report (7.11)
    Actions/{Users,Devices,Indicators,Email,Mailbox,Apps,Incidents}/
  Soar.Clients/                   Graph, Defender, Sentinel ARM, TI KQL, Logs Ingestion, Table Storage, approval and post-card workflows
  Soar.Responder/                 Function app
    Triggers/IncidentHttpTrigger.cs
    Triggers/ApprovalCallbackTrigger.cs
    Orchestrations/IncidentOrchestrator.cs
    Activities/SoarActivities.cs  Thin wrappers over WorkflowServices
    Intake/                       HTTP intake logic, testable without the runtime
    Local/OfflineClients.cs       Development-only stand-in clients
    Program.cs
tests/
  Soar.Testing/                   Shared fakes and Kit (a wired core over fakes)
  Soar.Core.Tests/                xUnit
  Soar.Clients.Tests/             Request shapes against a stub handler
  Soar.Responder.Tests/           Intake and Function surface
  fixtures/incidents/*.json       Sanitised trigger payloads
tools/replay/                     Posts a fixture to a local responder
```

The orchestration logic lives in `Soar.Core` behind `IWorkflowOperations`, so it's tested without the Durable runtime. The Durable orchestrator is a one-line adapter.

### 11.3 Core interfaces

```csharp
public enum ActionMode { Auto, RequiresApproval }

public interface IResponseAction
{
    string Name { get; }                       // "isolate-device"
    ActionMode DefaultMode { get; }
    TargetKind TargetKind { get; }             // User, Device, Indicator, Email
    ActionMode ModeFor(ActionRequest request); // e.g. block-indicator: Auto for hashes, approval for IPs

    Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);
    Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct);
    Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct);
}

public sealed record ActionRequest(
    string IncidentArmId,
    string TargetId,
    string Reason,
    string? ApprovedBy,
    string CorrelationId,
    string Playbook = "",
    IReadOnlyDictionary<string, string>? Parameters = null); // e.g. indicatorType, recipients
```

A base class handles the shared steps so each action only implements the API call:

```csharp
public abstract class ResponseActionBase : IResponseAction
{
    // 1. Kill switch and per-action switch
    // 2. Idempotency lookup
    // 3. Guards (protected identity/device, allowlist, target format). Fail closed.
    // 4. Approval check: an approval-gated action never runs without ApprovedBy
    // 5. DryRun short-circuit
    // 6. ExecuteCoreAsync, then one audit row
    protected abstract Task<ActionResult> ExecuteCoreAsync(ActionRequest r, CancellationToken ct);
}
```

As built, two steps moved: the fan-out cap is applied by the decision engine when it plans (it needs all targets at once), and the incident comment is written once per orchestration rather than once per action, so the analyst sees one comment.

### 11.4 Testing in code

- Unit tests for every action against fake clients, including: protected target is refused, DryRun calls nothing, a repeat call is a no-op, 429 is retried, and approval by the subject is rejected. **Built.**
- `DecisionEngine` tests driven by fixture incidents, so a rule change shows exactly which incidents change outcome. **Built**, including a snapshot across every fixture and playbook.
- Contract tests for the Logic App payload shape, using captured trigger payloads. **Built** against sanitised payloads; replace with real captured payloads from the dev tenant (K0).
- Serialisation tests for everything that crosses a Durable boundary. Added after the first local run found the Durable data converter couldn't read enums.
- The Functions glue (triggers, activities, orchestrator adapter) has unit tests over substitutes. The full host is also checked with `func start`, Azurite and `tools/replay` (11.5).

### 11.5 Local development

- `func start` with Azurite for storage, `DefaultAzureCredential` signed in as a developer in the dev tenant (section 13.1).
- `Soar__Mode=DryRun` by default in `local.settings.json` (git-ignored; a `local.settings.sample.json` is committed).
- A `tools/replay` console app that posts a fixture incident to the local Function, so the whole flow runs without Sentinel. **Built.**
- `Soar__Clients__Offline=true` (Development only) swaps every API client for a stand-in that logs, so the full Durable flow, including approvals, runs with no tenant. Steps in `docs/development.md`.
- Azure Functions Core Tools 4.16 or later. Older builds start but abort every Durable orchestration with a `TypeLoadException`.

### 11.6 Build status, decisions and deviations (v0.6)

*v0.7 adds JSON playbooks, GitOps, automatic updates, undo, six actions and the workbook. The README has current test counts.*

**Built and tested locally:** everything in sections 5 to 9 and 10 to 13, as listed in the README. That covers the responder (13 actions, guards, decision engine for all seven playbook types, enrichment, cards, weekly report), `infra/` (both network tiers, every module in section 12, Logic App workflows, automation and analytics rules, Lighthouse), `scripts/` (section 12 list plus `ConvertTo-AppSettings.ps1`, `New-ResponderAppRegistration.ps1` and a shared permission map), and `ci.yml`, `release.yml` and `deploy-client.yml`. Checks: 536 .NET tests, 133 Pester tests, zero build, Bicep, PSScriptAnalyzer or actionlint warnings, and a local Functions host run through every playbook including the approval round trip.

**Not built.** The gaps found by checking what sections 5 to 10 promise against the code on 27 December 2026.

| What | Section | What it needs |
|---|---|---|
| Reading Defender AIR's verdict and pending actions for a phishing report | 7.0, 7.1, C8 | Knowing whether an API offers them (section 19) |
| Telling the person who reported a phish what came of it | 7.1 step 8 | A way to send mail without broad `Mail.Send` |
| Telling a user's manager about a suspicious inbox rule | 7.6 | Decided against (27 December 2026): mail to a manager can tip off an insider |
| Clicks outside Safe Links, from `DeviceNetworkEvents` | 7.1 step 5 | A rule for which hosts count. A phish also links to ordinary sites |
| Threat actor context from `ThreatIntelObjects`, and MDTI articles | 5.4 | A tenant whose tables show what the connectors deliver |
| One approval card per phished user | 7.1 step 6 | Decided against (27 December 2026): one card per incident, 20 actions at most, keeps Teams quiet |
| The optional later phases: PowerShell sender block, C# Teams bot | 6.5, 5.5 | A decision |

 The MFA fatigue template now ships as the JSON playbook `mfa-fatigue`. **Done:** a dev-tenant deployment without Defender licences, tested with Sentinel-made incidents (`docs/dev-testing.md`). Section 19 lists what still needs a tenant with Defender.

**Decisions the code made.** These need Justin's confirmation; each is one place in `DecisionEngine` or `ModePolicy` to change.

| # | Topic | What the code does | Why |
|---|---|---|---|
| C1 | Revoke sessions mode | **Auto** on every identity incident. | Section 6.2 says Auto; quick win 7.5 says approval. The two disagree. 6.2 is the more specific playbook, and revoking is low impact. Switch to approval per client with `ApprovalOnly`, or change one line. |
| C2 | Confirm compromised | **Auto for High severity, approval otherwise.** | 6.2 says auto "when risk is High". User risk is now enriched (5.4) and shown on the card and comment, but it needs Entra ID P2 and can be missing or stale, so severity still decides. Switching the decision to risk level is a one-line change in `DecisionEngine.PlanUser` once a client confirms risk data is reliable. |
| C3 | Disable account | Planned **only for High** incidents, always approval. | 7.5: "Disable account as an extra approval option for High". |
| C4 | `ApprovalOnly` mode | Every step, including Auto ones, goes on one card. | 9.3 wording. One card per incident keeps Teams quiet. |
| C5 | `Off` mode | No actions, no cards and **no incident comment**. | Off is the strongest kill switch. DryRun still comments. |
| C6 | Kill switch mid-run | Mode is re-read on every action, so switching to Off while waiting for approval stops the approved action (audited as `Disabled`). | 9.3: the kill switch must work "within seconds". |
| C7 | Retries | 5xx retried for GET and for POSTs that only read (hunting queries, group checks), 429 for everything. | 11.1 said "429 and 5xx". Retrying a POST `isolate` after a 5xx can submit it twice; idempotency only covers our own repeats. |
| C8 | Phishing verdict | Auto soft delete for a message with `Phish`, `Malware` or `HighConfPhish` in its threats, and its copies; approval otherwise. An unrelated message on the same incident doesn't inherit the verdict. | 7.1 step 4. AIR verdict lookup isn't built yet. |
| C9 | Indicators without a TI match | Not blocked, noted in the comment. | 6.4 trigger says "that TI marks as malicious". |
| C10 | Approver identity | The responder resolves the approver's UPN in Graph, then requires an enabled account in `SOAR-Approvers` that isn't a user target of any step on the card. | 5.5 approval rules. |
| C11 | Missing config | Missing protected group, approver group, tenant or allowed callers makes the matching check refuse everything. | Fail closed. |
| C12 | Protected device names | `Devices` entries match machine ID, full DNS name, or the short host name. | Easier to fill in at onboarding. |
| C13 | Graph SDK | Not used; typed `HttpClient` instead. | See 11.1. |
| C14 | `notify` playbook | Runs on every new incident (automation rule order 2). It writes the 7.2 enrichment comment, applies 7.10, and posts 7.3, 7.7 and 7.8 cards. | One entry point for every incident. |
| C15 | Teams cards | A new action `notify-teams` that runs in DryRun, ApprovalOnly and Enforce; only Off stops it. | Cards are how DryRun output reaches people. |
| C16 | Business hours | An unknown time zone counts as in hours. | A config mistake sends a card rather than hiding a Medium incident. |
| C17 | Priority cards (7.7, 7.8) | Never closed as noise and never suppressed as duplicates. | |
| C18 | Noise reduction (7.10) | A rule with no `reviewBy` never closes. Accounts that couldn't be checked count as protected. A rule must match every alert on the incident, so a real alert merged into a noisy incident keeps it open. Duplicates need the same alerts and a shared entity, and skip the Teams card only when an earlier one was severe enough, and at a time of day, to get one. Closes use BenignPositive / SuspiciousButExpected. | Fail closed on hiding incidents. |
| C19 | Phishing clean path (7.1) | Needs every point positively shown: no malicious verdict, no TI match (including sender and domain), authentication known and passed, and clicks actually checked. | "Clean" must be evidence, not missing data. |
| C20 | Phishing copies | Copies inherit the malicious verdict; more than `maxCopies` makes the soft delete approval-gated; only users who actually reached the URL are escalated. | Fan-out cap (9.6) applied to email. |
| C21 | Force password change | Built as `force-password-change`, behind `phishing.forcePasswordChangeWithoutRiskPolicy` (default off). | 7.1 step 6. Microsoft Learn: for app-only, `User-PasswordProfile.ReadWrite.All` is the least-privileged permission (the directory-role requirement applies to delegated calls). **To verify** in the dev tenant how it behaves against users who hold admin roles; the protected-identity guard refuses those anyway. |
| C22 | Inbox rules (7.6) | Suspicious = forward, redirect or forward-as-attachment to a domain that isn't the user's or allowlisted; or delete or move to Archive, Junk or Deleted with fraud keywords; or move anything to RSS or Conversation History, which nobody files mail in; or a rule that hides every message. No automated rollback; the rule definition is kept in the incident comment. | A rule that hides one supplier's replies names the sender and has no keyword (28 December 2026). Deleting a rule always needs approval, so a wrong guess costs a look. |
| C23 | OAuth consent (7.9) | Only per-user grants with high-risk scopes are revoked, plus revoke sessions for those users. Tenant-wide admin consent stays manual, noted on the card. Rollback re-creates the grant. | Revoking tenant-wide consent breaks every user of the app. |
| C24 | Device playbook (7.4) | Also blocks file hashes with a TI match automatically. | 7.4 text. |
| C25 | No Entra ID P2 | `confirm-compromised` isn't planned and user risk isn't looked up. | Licence flags (12). |
| C26 | Protected roles in config | `roleTemplateIds` adds to the 12 defaults and can't remove them. | .NET config binding appends to list defaults; also safer. |

**Deviations from this design**, made during the build. Each needs Justin's sign-off.

| # | Section | Deviation | Why |
|---|---|---|---|
| V1 | 10.9 | The deploy identity gets a **custom set-only Key Vault role** (`infra/onboarding/secretWriterRole.bicep`) on the SOAR vault, plus Graph `Application.Read.All` for the drift check. | The pipeline writes the two workflow callback URLs (SAS) after zip deploy, and `Test-AppRoles.ps1` reads app role assignments. It still can't read secrets. |
| V2 | 8 | The deploy identity also needs Resource Policy Contributor and Locks Contributor on the SOAR resource group, and Log Analytics Contributor on the Sentinel workspace (for `SoarAudit_CL` and rules). | Bicep creates policy assignments, locks and the custom table. |
| V3 | 10.6 | The Logic App's storage account keeps shared key access on for its content share (blob, queue and table use identity), with a policy exemption. | Microsoft documents that the Workflow Service Plan can't run with key access disabled. |
| V4 | 10.2 | The strict tier needs a /23. | The 10.2 subnets plus two firewall /26 subnets don't fit in a /24. |
| V5 | 7.7 | The break-glass rule runs every 5 minutes, not NRT. | The GA Bicep types don't include NRT rules. |
| V6 | 5.1, 7.7 to 7.9 | Labels `soar-breakglass`, `soar-privileged-role` and `soar-oauth-consent` come from order-1 automation rules keyed on the analytics rule IDs. | Analytics rules can't set labels. |
| V7 | 5.1 | No order-1 noise-suppression automation rule. | 7.10 is done in code through `notify`, where protected identities can be checked. |
| V8 | 5.1 | `respond-ioc` is always enabled. | No quick-win key gates it. |
| V9 | 15 | Telemetry goes to `law-soar-telemetry` (10.6), not the client's workspace (15). | Section 10.6 is the later, network-isolated design. |
| V10 | 10.8 | VNet flow logs and the subscription activity log are left to the client admin. Defender subscription plans are opt-in; Defender for Storage is per account. | They're subscription-wide and may already exist. |
| V11 | 13.2 | Deploys run Bicep twice: pass 1 without automation rules, then zip deploy, then pass 2 with rules, then the callback URLs (each Bicep pass resets them to a placeholder). | Sentinel checks that a rule's playbook exists. |
| V12 | 13.2 | The smoke test only posts a fixture while the client is in DryRun or Off, and checks for 202, not the audit row. It needs `Responder.Invoke` on the deploy identity (`Grant-AppRoles.ps1 -DeploySmokeTest`). | A fixture must never cause a real action or card. |
| V13 | 10.8 | Only lock removal raises an alert, not Key Vault access by other identities, or network, Easy Auth and role changes. | Every deployment makes the last three itself, and an Activity Log alert can't leave out one caller, so they'd fire each time. The Key Vault log's identity columns haven't been seen in a tenant yet. Recorded as residual risk R12. |
| V13 | 7.11 | The weekly report schedule is UTC (default Sunday 22:00 UTC = Monday 08:00 AEST). | Flex Consumption has no `WEBSITE_TIME_ZONE`. |
| V14 | 10.4 | The responder app registration requests v2 tokens so it can use `api://soar-responder-<client>`; Easy Auth accepts both that URI and the client ID as audience. Tier `none` also allows the Logic App's own outbound IPs. | Entra identifier-URI rules; the `LogicApps` tag may not cover Standard. |

## 12. Infrastructure as code and repo layout

Per decision D5, the repo is a **kit**: one codebase, released in versions, deployed separately into each client's own tenant and subscription. Nothing runs across clients. No shared Function app, no shared identity, no shared storage, no data from one client in another's tenant. Adding a client means adding a folder, not changing code.

Bicep is the primary IaC, matching what the operator already uses for Azure. Terraform (`azurerm` plus `azapi` for Sentinel resources) is a workable alternative if a client standardises on it; the module boundaries below map one to one.

```
sentinel-soar/
  DESIGN.md
  README.md
  CHANGELOG.md                    Kit release notes (semver)
  infra/
    main.bicep                    Entry point, one deployment per client environment
    modules/
      functionApp.bicep           Flex Consumption plan, app, Easy Auth, settings,
                                  public access off, VNet integration
      logicAppStandard.bicep      WS1 plan, app, workflows, access restrictions,
                                  VNet integration
      network.bicep               VNet, subnets, NSGs, route tables
      natGateway.bicep            Standard tier egress
      firewall.bicep              Strict tier: Azure Firewall Basic, FQDN rules
      privateEndpoints.bicep      Function, Logic App, storage, Key Vault, AMPLS
      privateDns.bicep            privatelink zones and VNet links
      ampls.bicep                 Azure Monitor Private Link Scope
      runner.bicep                Per-client self-hosted runner, no public IP
      policy.bicep                Azure Policy assignments on the SOAR RG
      locks.bicep                 CanNotDelete locks
      defenderForCloud.bicep      Defender plans for the SOAR resources
      diagnostics.bicep           Diagnostic settings to Sentinel
      identity.bicep              User-assigned MIs
      keyVault.bicep
      storage.bicep
      monitoring.bicep            App Insights (workspace-based), alerts
      auditTable.bicep            SoarAudit_CL table, DCE, DCR
      workflows/                  Workflow definitions (respond-*, notify, approval)
      sentinelAutomationRules.bicep
      sentinelAnalyticsRules.bicep  Quick wins 7.7, 7.8, 7.9 and audit alerts
      rbac.bicep                  Azure role assignments
    lighthouse/
      delegation.bicep            Azure Lighthouse offer, same for every client
  clients/
    _template/                    Copied for each new client
      params.prod.bicepparam      Subscription, region, workspace ID, names
      params.pilot.bicepparam     Optional: same tenant, tries new releases first
      soar.config.json            Protected accounts and groups, protected devices,
                                  approver group, Teams team and channel IDs,
                                  allowlists, known-benign rules, quick-win toggles,
                                  business hours and time zone, licence flags,
                                  network settings: tier (standard | strict),
                                  address space, existing central DNS (optional),
                                  egress allowlist additions
      ONBOARDING.md               Filled-in questionnaire and checklist (section 18)
    <client-short-name>/          One folder per client, same shape
  scripts/
    Grant-AppRoles.ps1            Graph + WindowsDefenderATP app roles on the MI
                                  (run by a client admin via PIM, not the pipeline)
    Test-AppRoles.ps1             Read-only drift check used by the pipeline
    New-ProtectedGroups.ps1       SOAR-Protected-Identities, SOAR-Approvers
    Set-KillSwitch.ps1
    Test-ClientConfig.ps1         Validates soar.config.json against the schema
  schemas/
    soar.config.schema.json
  src/                            (section 11.2)
  tests/
  tools/replay/
  docs/
    runbook.md                    Shared runbook, client-specific values pulled from config
    onboarding-checklist.md
    playbooks/*.md                One page per playbook and quick win
  .github/workflows/
    ci.yml
    release.yml
    deploy-client.yml
```

Rules:

- **Code is the same for every client.** Client differences live only in `clients/<name>/`. If a client needs behaviour the config can't express, add a config option to the kit, don't fork.
- **Config is validated in CI** against `schemas/soar.config.schema.json`, so a typo in a protected-group ID fails the build, not the guard.
- **Client config holds IDs, not secrets.** Group object IDs, channel IDs and subscription IDs are not sensitive enough to need Key Vault, but they don't belong in public: keep `clients/<name>/` in a private deployment repository.
- **Licence flags** in config (for example `defenderForOffice365Plan: 2`, `entraIdP2: true`) switch quick wins and enrichment fields on or off, so one release works for clients on different licences.

## 13. CI/CD and environments

### 13.1 Environments

There is no existing test tenant (decision D3). Environments:

| Environment | Where | Purpose |
|---|---|---|
| `dev` | A Microsoft 365 E5 developer sandbox or E5 trial tenant, plus a pay-as-you-go Azure subscription for Sentinel and the kit resources | Kit development and end-to-end tests before a release |
| `<client>-pilot` (optional) | The client's own tenant and Sentinel workspace, in a resource group of its own | Trying a new release of the kit before prod gets it. Only one of the two handles incidents (`deployment.incidentsHandledBy`) |
| `<client>-prod` | The client's own tenant | Normal running |

**Getting a dev tenant.** Options, cheapest first:

1. **Microsoft 365 E5 developer sandbox.** Free, 25 user licences, E5 features. Eligibility is limited: Visual Studio Professional or Enterprise (standard, not monthly) subscribers, ISV Success members, or companies in eligible tiers of the Microsoft AI Cloud Partner Program. With Visual Studio it renews for the life of the subscription; joined directly, it lasts up to 90 days ([Microsoft Learn](https://learn.microsoft.com/en-us/office/developer-program/join-with-visual-studio), [FAQ](https://learn.microsoft.com/en-us/office/developer-program/microsoft-365-developer-program-faq)). Developer subscriptions are for development only and can be revoked if used otherwise. **To verify** whether the MSP qualifies through its partner programme tier or a Visual Studio subscription.
2. **Microsoft 365 E5 trial tenant.** Microsoft's Defender XDR trial lab guide sets one up with 25 licences "for a month" ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/setup-m365deval)), while the general trial terms say 90 days ([Microsoft Learn](https://learn.microsoft.com/en-us/legal/microsoft-365/microsoft-365-trial)). Fine for a burst of testing, not for an ongoing dev environment. **To verify** the current trial length in Australia.
3. **Cheapest paid option.** A small permanent tenant with a few Microsoft 365 E5 or Defender Suite licences. More cost, no expiry worries.

Sentinel runs in an Azure subscription, so any of these also needs an Azure subscription linked to the dev tenant. **To verify** the current Sentinel free trial terms for new workspaces.

**Pilot in the client tenant.** Microsoft itself recommends piloting Defender in the production tenant, because a trial lab has no real threats and its settings can't be moved across ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/pilot-deploy-overview)). The same applies here. Every client starts with:

1. `Soar__Mode=DryRun` for at least one week. Real incidents, full enrichment, write-back and audit, no response API calls.
2. Then `ApprovalOnly`, with `pilot.userGroupId` and `pilot.deviceTag` in config limiting actions to named test users (an Entra group) and test devices (an MDE tag). Anything outside them stays DryRun, and so does anything that isn't about one person or device: blocking an indicator, and closing an incident.
3. Then the `pilot` block removed and the agreed Auto actions moved to `Enforce`.

### 13.2 GitHub Actions

This section is about your private deployment repository, where all jobs use self-hosted runners registered to it. **Never register a self-hosted runner to a public repository, this one included**: anyone can open a pull request there, and its workflow could run on the runner. The public kit repo only uses GitHub's own runners. Build and release jobs use a dedicated CI runner with the label `soar-ci`; client deployments use that client's own runner inside its VNet, `runs-on: [soar-deploy, <client>, <environment>]` (section 10.7). Client runners carry no default labels, so `self-hosted` never matches one. The runners are confirmed able to deploy to Azure (decision D4). GitHub-hosted runners are not used.

*As built (v0.5):* `ci.yml` exists and needs no Azure access. Its `runs-on` comes from the repository variable `CI_RUNNER` and falls back to `ubuntu-latest` until the general self-hosted runner is registered. Set `CI_RUNNER=soar-ci` (the dedicated CI runner's label) to follow this section. Never set it to `self-hosted` or a client runner's label: CI runs pull request code. `release.yml` and `deploy-client.yml` aren't built.

**`ci.yml`** (pull requests):

1. `dotnet build` and `dotnet test` with coverage.
2. `az bicep build` and `az bicep lint` on `infra/`.
3. Validate every `clients/*/soar.config.json` against the schema.
4. `what-if` against `dev`.
5. Dependency and secret scanning.

**`release.yml`** (tag `vX.Y.Z` on `main`):

1. Build and test.
2. Deploy to `dev` and run the end-to-end suite (section 14).
3. Publish the Function zip, compiled Bicep (ARM JSON) and Logic App templates as release assets. Each client deploys a specific release, never `main`.

**`deploy-client.yml`** (manual dispatch with inputs `client` and `version`, or a push that changes `clients/<name>/`):

1. Uses a GitHub environment per client: `<client>-pilot` and `<client>-prod`. Each environment holds that client's tenant ID, subscription ID and deploy identity client ID as environment variables, and has required reviewers. No secrets are stored.
2. Runs on the client's runner inside its VNet, then signs in with `azure/login` using GitHub OIDC and the federated credential on that client's `gh-deploy-<client>` app registration, which lives in the client's tenant and only has rights on that client's resource group. A job for client A physically can't touch client B.
3. Download the requested release assets, deploy Bicep with `clients/<client>/params.<env>.bicepparam`, publish the Function package, push config to app settings.
4. Run `scripts/Test-AppRoles.ps1` (read-only) and fail if the Graph and Defender grants don't match the release. Granting is done by a client admin through PIM with `Grant-AppRoles.ps1`, never by the pipeline (section 10.9).
5. Smoke test: post a fixture incident with DryRun forced and check the audit row arrives in that client's workspace.

A matrix job can roll a release out to several clients, but each client is a separate job with its own environment approval. Clients can sit on different versions; `clients/<name>/release.json` says which release each environment runs (D11, D12).

Self-hosted runners need the .NET SDK, Azure CLI with Bicep, PowerShell 7 and the Functions Core Tools. They must not keep cached Azure credentials between jobs. The general runner never deploys to a client; only the client's own runner does.

### 13.3 Access to client tenants: Azure Lighthouse

Azure Lighthouse fits the Azure side (Sentinel workspace, resource group, Logic Apps, Function app), and it suits a multi-client kit well: MSP engineers see every client's delegated subscriptions from the MSP tenant.

- The same `infra/lighthouse/delegation.bicep` offer goes to every client, so access is consistent.
- Suggested authorisations: Microsoft Sentinel Contributor and Logic App Contributor for engineers, Reader for wider staff, Contributor on `rg-soar-prod` for the small deploy group. All are eligible through PIM except Reader, the right to remove the delegation, and User Access Administrator in the limited form below, which Lighthouse doesn't allow to be eligible.
- Lighthouse can't hand out Owner, and User Access Administrator is only allowed for assigning listed roles to managed identities in the client tenant, through `delegatedRoleDefinitionIds` ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/lighthouse/concepts/tenants-users-roles)). We list Microsoft Sentinel Responder and Microsoft Sentinel Automation Contributor there so the MSP can wire playbook identities without client admin help.

Lighthouse does **not** cover Entra ID, Graph consent or the Defender portal. For those:

- Graph and WindowsDefenderATP app role grants need a client Privileged Role Administrator or Global Administrator once, at onboarding (scripted for them to run, or run with them).
- For Defender portal access, use GDAP through Partner Center, or a small number of client-tenant accounts for MSP staff with PIM. Record which per client in `ONBOARDING.md`.

## 14. Testing approach

| Layer | How |
|---|---|
| Unit | xUnit on `Soar.Core`, run in CI |
| Config | Schema validation of every client config; tests that each licence flag combination produces a valid deployment |
| Orchestration | Durable Functions tests with fake activities |
| Integration (`dev`) | `tools/replay` posts fixture incidents to the deployed dev app; assert audit rows and incident comments |
| End to end (`dev`) | Raise real alerts on test devices with the MDE detection test command, plus Defender for Office 365 Attack simulation training for phishing ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/attack-simulation-training-get-started)). Confirm automation rules fire, Logic Apps run and actions land. Run before every release. |
| Safety (`dev`) | Tests that try to act on a break-glass account, a Global Administrator and a protected device; all must be refused. Run before every release. |
| Client pilot | DryRun week, then ApprovalOnly against the pilot group, then full scope (section 13.1). A short attack simulation phishing campaign to the pilot group exercises quick win 7.1 for real. |
| Production | Review the audit table weekly in the first month at each client, then via the weekly report (7.11). |

We believe the old Defender for Endpoint "evaluation lab" is no longer offered, so we plan on our own test VMs in the dev tenant. **To verify** both points, and current Microsoft guidance for simulated MDE alerts, before building the test plan.

## 15. Operations

### Monitoring and alerts

- Application Insights (workspace-based, into the client's workspace) for traces, dependencies and failures.
- Azure Monitor alerts to the MSP on-call channel for: Logic App run failures (any), Function exceptions above a threshold, and zero responder invocations in 4 hours when incidents exist (broken wiring). An approval nobody answered is a Teams card instead (section 5.5), because it needs the SOC, not the platform team.
- Sentinel analytics rules on `SoarAudit_CL` (section 9.5).
- A small Sentinel workbook: actions per day, approvals vs denials, mean time to contain, skipped-protected count.

### Runbook (`docs/runbook.md`)

- How to turn on the kill switch, at each level.
- How to roll back each action (pulled from the playbook table).
- What to do when a protected target is hit.
- Approval etiquette: who approves, expected response time, what to check before approving isolation.
- Quarterly review: protected group membership, approver group, allowlists, indicator expiry, Logic App connection health (the Teams connection's service account password and MFA status).

### Change control

All changes go through pull requests. Production deploys need an approval in the GitHub `prod` environment. Changes to guards, the protected roles list or `DecisionEngine` need a second reviewer.

## 16. Cost estimate

Rough, per client deployment, for a small client handling up to a few hundred incidents a month. Excludes Sentinel ingestion and licences, which the client already pays. All figures are **estimates in USD at Microsoft's published or example rates** and need checking against the [Azure pricing calculator](https://azure.microsoft.com/en-us/pricing/calculator/) for the client's region (likely Australia East) before quoting.

### 16.1 Application layer (both tiers)

| Item | Basis | Estimate per month |
|---|---|---|
| Function app (Flex Consumption) | Free grant of 250,000 executions and 100,000 GB-s per subscription per month on on-demand meters ([Azure pricing](https://azure.microsoft.com/en-us/pricing/details/functions/)) | $0 to $5 |
| Logic App Standard, WS1 | 1 vCPU, 3.5 GB; Microsoft's example rate is $175.16 a month ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-pricing)). Managed connector calls (Sentinel, Teams) are billed on top at the standard connector rate (**to verify**) | About $175 to $180 |
| Storage accounts (Function, Logic App) | State, idempotency, workflow storage | Under $5 |
| Key Vault | A few thousand operations | Under $1 |
| Telemetry workspace and `SoarAudit_CL` | Small volume; audit rows billed at the client's Sentinel rate | $5 to $20 |
| **Subtotal** | | **About $185 to $210** |

The move from Consumption to Logic App Standard is the single biggest cost change in this version. It's the price of a private-only Function app.

### 16.2 Network and hardening

| Item | standard | strict | Basis |
|---|---|---|---|
| Private endpoints (about 12: Function, Logic App, 2 storage accounts x 4 services, Key Vault, AMPLS) | About $90 | About $90 | Per-endpoint hourly charge plus data processed ([Azure pricing](https://azure.microsoft.com/en-us/pricing/details/private-link/)). Sharing one storage account between Function and Logic App would save 4 endpoints (**to verify** supportability) |
| Private DNS zones (about 10) | About $5 | About $5 | Per-zone monthly charge plus queries |
| NAT gateway plus public IP | About $35 | n/a | Hourly plus per-GB; traffic here is tiny |
| Azure Firewall Basic plus public IPs | n/a | About $295 plus data | About $0.395 an hour deployment charge plus about $0.065 per GB processed at US example rates ([Azure pricing](https://azure.microsoft.com/en-us/pricing/details/azure-firewall/)) |
| Runner (small Linux VM, no public IP) | About $15 to $40 | About $15 to $40 | Depends on size; a Container Apps job runner may be cheaper (**to verify**) |
| Defender for Cloud plans (App Service, Storage, Key Vault, Resource Manager) | About $20 to $45 | About $20 to $45 | Per resource or per transaction (**to verify** current rates) |
| Workload ID Premium (deploy SP) | $3 (recommended) | $3 | US$3 per workload identity per month ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-faqs)) |
| **Subtotal** | **About $170 to $220** | **About $430 to $480** | |

### 16.3 Totals per client per month (estimate)

| Tier | Estimate |
|---|---|
| standard | **About US$355 to $430** |
| strict | **About US$615 to $690** |

For comparison, v0.3's public-endpoint design was about $10 to $35. The difference is almost entirely Logic App Standard, private endpoints and, for strict, the firewall. Ways to bring it down, each with a trade-off: share one storage account, use a Container Apps job runner that only runs during deployments, or share a firewall in a client's existing hub VNet if they already run one (then egress rules sit with the client).

The biggest variable cost lever is still log volume. Set App Insights sampling and keep audit rows small.

## 17. Phased rollout

Two tracks: building the kit once, then onboarding each client.

### Kit build

| Phase | Scope | Exit criteria |
|---|---|---|
| K0. Dev environment (1 to 2 weeks) | Dev tenant (section 13.1), Azure subscription, Sentinel workspace, a few test VMs and mailboxes, full section 10 network build in strict tier so both tiers get tested | Defender alerts and Sentinel incidents flowing in dev |
| K1. Foundation, release 0.1 (1 to 2 weeks) | Repo, CI/CD on self-hosted runners, Bicep, client config schema, responder with enrichment and write-back, quick wins 7.2, 7.3, 7.7, 7.8, 7.11 | Every dev incident gets an enrichment comment and correct tags; break-glass rule pages |
| K2. Phishing, release 0.2 (2 weeks) | Quick win 7.1 end to end, Teams approval flow | Attack simulation campaign in dev handled correctly in DryRun and Enforce |
| K3. Identity and device, release 0.3 (2 weeks) | Quick wins 7.4, 7.5, 7.6 and playbooks 6.2 to 6.4 | End-to-end and safety tests pass |
| K4. Release 1.0 (1 week) | Quick wins 7.9 and 7.10, onboarding checklist, runbook, docs | First client onboarded on release 1.0 |
| Later | Optional PowerShell function for sender block and mailbox forwarding (D2); C# Teams bot only if needed (D1); MFA fatigue template | As needed |

### Per-client onboarding (about 3 to 4 weeks elapsed, little effort)

| Step | Scope | Exit criteria |
|---|---|---|
| C0. Questionnaire and access (week 1) | Section 18 questionnaire, Lighthouse offer accepted, GDAP or accounts for Defender, admin consent for app roles, protected and approver groups, attack disruption exclusions for break-glass, `clients/<name>/` created | Checklist complete |
| C1. Deploy in DryRun (week 1 to 2) | Deploy the current release, all quick wins enabled in DryRun | A week of real incidents with correct enrichment and "would have done" audit rows, reviewed with the client |
| C2. Pilot (week 2 to 3) | `ApprovalOnly` against the pilot group; a short phishing simulation to pilot users | Approvers have used the Teams cards; no guard failures |
| C3. Full scope (week 3 to 4) | Remove pilot scope; move agreed Auto actions (phishing soft delete on malicious verdict, scan and collect, clean close) to `Enforce` | Client sign-off |
| C4. Tune (ongoing) | Monthly audit review, move more actions to Auto based on data, upgrade to new kit releases | Agreed quarterly |

## 18. Per-client onboarding questionnaire and checklist

The provider-side questions from v0.1 are answered (see Decisions). What's left is per client. These go in `clients/<name>/ONBOARDING.md`.

### Questionnaire

1. **Licences.** Microsoft 365 E5 or Defender Suite (previously E5 Security), or separate Defender for Endpoint P2, Defender for Office 365 P2 and Entra ID P2? These decide which quick wins and enrichment fields switch on.
2. **Portal.** Has the Sentinel workspace been onboarded to the Defender portal yet? If not, when (the Azure portal deadline is 31 March 2027)?
3. **Threat intel connectors.** Which Microsoft TI connectors are enabled in Sentinel (Microsoft Defender Threat Intelligence connector, any others)? Is `ThreatIntelIndicators` populated?
4. **Teams.** Which team and channel host SOC cards? Who owns the service account for the Teams connector?
5. **Approvers.** Who are the named approvers, including after hours? Is the MSP on-call an approver?
6. **Break-glass and protected assets.** Which accounts are break-glass? Which other accounts must never be touched? Which servers or devices must never be isolated?
7. **Current Defender settings.** AIR automation level per device group, user reported message settings, whether attack disruption is on, and any existing exclusions.
8. **Access model.** Azure Lighthouse for the subscription, plus GDAP or named accounts for Entra and Defender? Who can grant the one-off Graph and Defender API admin consent?
9. **Network.** Full-tunnel VPN in use? It changes how safe device isolation is.
10. **Pilot group.** Which users and devices form the pilot group?
11. **Change control.** Any CAB approval or notice period for new automation?
12. **Reporter notifications.** Does the client want users told the outcome of their phishing reports, and is Defender's own feedback email already on?
13. **Business hours and time zone** for notification rules and the weekly report.
14. **Network tier.** standard or strict (section 10)? Does the client already run a hub VNet, Azure Firewall or central private DNS we should use instead of our own?
15. **Address space.** A free /24 for the SOAR VNet that won't clash with the client's networks.
16. **Workload ID Premium.** Will the client license it so Conditional Access can lock the deploy identity to the runner's egress IP?
17. **Policy and Defender for Cloud.** Any existing policy assignments or Defender for Cloud plans at subscription level that our resource group inherits or conflicts with?

### Checklist

- [ ] Questionnaire answered and saved in `ONBOARDING.md`
- [ ] Licence flags set in `soar.config.json`
- [ ] Lighthouse offer accepted
- [ ] GDAP relationship or MSP accounts in place for Entra and Defender
- [ ] `rg-soar-prod` created, Sentinel workspace ID recorded
- [ ] `gh-deploy-<client>` app registration with GitHub OIDC federated credential; GitHub environments `<client>-pilot` and `<client>-prod` created with reviewers
- [ ] `SOAR-Protected-Identities` and `SOAR-Approvers` groups created and populated
- [ ] Break-glass accounts also excluded in Defender XDR attack disruption
- [ ] Teams service account created, licensed, added to the SOC channel, excluded from automation
- [ ] Network tier and address space set in `soar.config.json`
- [ ] Network, private endpoints, DNS zones and runner deployed; runner registered to the repo with the `<client>` label
- [ ] Function app, storage, Key Vault and telemetry confirmed unreachable from the internet (test from outside)
- [ ] Logic App access restriction allows only the `AzureSentinel` (and if needed `AzureConnectors`) service tags
- [ ] Policy assignments, locks, diagnostic settings and Defender for Cloud plans in place
- [ ] Conditional Access for workload identities on `gh-deploy-<client>` (if licensed)
- [ ] Release deployed in DryRun; client admin ran `Grant-AppRoles.ps1` through PIM
- [ ] Smoke test passed, first audit row seen
- [ ] DryRun review done, pilot started, full scope signed off

## 19. Items to verify before build

Found during the v0.6 build (also in `docs/deployment.md`):

- Teams "Post adaptive card and wait for a response" in Logic App Standard: the response shape (`responder.userPrincipalName`, `submitActionId`, `data.*`), whether the timeout accepts an expression, the post-card path, and how RichTextBlock renders.
- Flex Consumption: Easy Auth with public access off, Durable on identity-based storage, `config-zip` over the private endpoint, and `FunctionAppLogs` for the zero-invocations alert.
- Logic App Standard on private storage with a pre-created content share; strict-tier firewall hosts for managed connectors.
- Built-in Azure Policy IDs (only checked against the azure-policy repo) and Sentinel automation rule `AlertProductNames` values.
- Whether the Easy Auth v2 issuer setting accepts v1 managed identity tokens.
- `listCallbackUrl` through `hostruntime` at api-version 2024-04-01.
- `GET machines/{id}` with `Machine.Read.All` (Learn lists only `Machine.ReadWrite.All` for that endpoint).
- Inbox-rule folder lookup (`GET mailFolders/{id}`) may need `Mail.ReadBasic.All` beyond `MailboxSettings.ReadWrite`. If it fails, those rules aren't assessed and a note says so.
- The weekly report's `SentinelHealth` query in a workspace without that table: `union isfuzzy` should return no rows. If Log Analytics calls it a partial error instead, the report says the health query failed.
- Advanced Hunting column and ActionType names: `EntraIdSignInEvents`, `EmailPostDeliveryEvents`, `UrlClickEvents`, `AuthenticationDetails`. Also the SecurityIncident and SecurityAlert entity keys the related-incidents and weekly-report queries use.
- "Alert added" automation rules: that they fire on merges too, and that the payload then lists every alert.
- How long Defender alerts take to reach `SecurityAlert`. Runs on part of an incident ask before every action until then.
- The 7.9 incident's custom details shape (the parser reads `alerts[].properties.additionalData["Custom Details"]`).
- App-only `forceChangePasswordNextSignIn` with `User-PasswordProfile.ReadWrite.All` (C21), including against users with admin roles.

Network and hardening (section 10):

- Teams "wait for a response" callback and managed connector traffic with Logic App Standard access restrictions: whether the `AzureConnectors` service tag is needed, and which outbound endpoints.
- SCM access restrictions on Flex Consumption with public access disabled.
- Flex Consumption deployment with fully locked storage, and whether the service endpoint fallback is needed.
- Whether requiring a function key in addition to Easy Auth adds value on a private endpoint.
- Any service tag covering `api.security.microsoft.com`, and the regional Defender API host for Australian tenants.
- Azure Firewall Basic throughput and feature limits in the client's region.
- Default outbound access behaviour for new VNets and subnets.
- Side effects of adding the client's Sentinel workspace and DCE to our AMPLS (AMPLS changes DNS VNet-wide).
- What identifies PIM in `AuditLogs` besides the app name `MS-PIM`, which rule 7.8 leaves out. Whoever can register an app and give it `RoleManagement.ReadWrite.Directory` could call it that and assign a role unseen. The service principal ID or `LoggedByService` may do, but needs real PIM events to check against: a wrong guess would page on-call for every activation.
- Defender for App Service coverage of Flex Consumption and Logic App Standard, and current Defender for Cloud prices.
- Built-in Azure Policy definitions that support deny for Flex Consumption and Logic App Standard settings.
- Whether one storage account can safely serve both the Function app and the Logic App.
- Container Apps job as a cheaper ephemeral runner.
- Private endpoint and NAT gateway prices in Australia East.


Threat intel and data:

- Current name of the Microsoft Defender Threat Intelligence connector after MDTI convergence, and what each client gets from it.
- MDTI API licensing (Graph `security/threatIntelligence`) for optional enrichment.
- Sign-in table names in Advanced Hunting (`AADSignInEventsBeta` vs `EntraIdSignInEvents`).
- Which `Email*` Advanced Hunting tables are available with Defender for Office 365 Plan 1 only.

Phishing and quick wins:

- Whether AIR pending actions can be read and approved through an API.
- Least-privilege app permission for forcing a password change at next sign-in, and its limits on admins.
- Restricting `MailboxSettings.ReadWrite` (and any reporter-notification mail send) with Exchange RBAC for Applications.
- Whether "merge incidents" is available through the API for Defender-portal incidents.
- Current Entra detection names for MFA fatigue.
- Defender for Cloud Apps app governance licensing.
- Defender for Business API parity with Defender for Endpoint P2.

Platform:

- Enhanced automation rules plus generated playbooks calling an external HTTP endpoint, and their GA status.
- Whether Defender XDR streaming exposes incident-level events usable as a trigger.
- Timing of the incident to "case" transition and when to switch Logic App triggers to the Defender SOC case trigger.
- Sentinel incidents ARM API vs Graph `security/incidents` for write-back on Defender-originated incidents.
- `Connect-ExchangeOnline -ManagedIdentity` on Azure Functions Flex Consumption, and the narrowest Exchange role that can manage the Tenant Allow/Block List (later phase, D2).
- Graph beta `tenantAllowOrBlockListAction` as an alternative sender block path (later phase).
- Exact app-only behaviour of `User.EnableDisableAccount.All` against accounts with privileged roles.
- Device group scoping for app-only WindowsDefenderATP tokens under Unified RBAC.
- Microsoft Graph Bicep extension support for app role assignments to managed identities.
- RBAC Administrator condition syntax to restrict the deploy identity to specific roles.
- Durable Functions (isolated, Azure Storage provider) on Flex Consumption with identity-based storage. The code targets .NET 10 and Durable worker extension 1.22.
- Least-privilege Graph permission for the approver check's `checkMemberGroups` call (`GroupMember.Read.All` expected).
- Whether `riskyUsers/confirmCompromised` accepts the responder's app-only token with `IdentityRiskyUser.ReadWrite.All` alone.
- Logic Apps standard connector price per call.

Testing:

- Replace the sanitised fixtures in `tests/fixtures/incidents` with real captured trigger payloads from the dev tenant (sanitised), and check entity property names (`MdatpDeviceId`, `networkMessageId`, `p2Sender`, `threats`) against them.
- Whether the MSP qualifies for the Microsoft 365 E5 developer sandbox (partner tier or Visual Studio subscription).
- Current Microsoft 365 E5 trial length in Australia, and Sentinel free trial terms.
- Whether the MDE evaluation lab is really gone, and current Microsoft guidance for generating test MDE alerts.
