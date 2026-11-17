# Sentinel SOAR toolkit: design

**Owner:** Justin Middler
**Clients:** the MSP's Microsoft-only clients. A reusable kit, deployed once per client tenant.
**Status:** Draft v0.3, 17 Nov 2026
**Repo:** `jusso-dev/sentinel-soar-kit` (private)

**Changelog**

- v0.1, 17 Nov 2026: first draft.
- v0.2, 17 Nov 2026: Justin's decisions D1 to D7, default quick wins, Microsoft-only threat intel, multi-client kit structure.
- v0.3, 17 Nov 2026: made provider-neutral (no MSP branding), repo moved to `jusso-dev/sentinel-soar-kit`.

---

## Decisions (17 Nov 2026)

Justin answered the provider-side open questions from v0.1. These are now settled and the rest of the document follows them.

| # | Question | Decision |
|---|---|---|
| D1 | Teams approvals: Logic App connector or C# Teams bot? | **Logic App Teams connector.** It's the design. A C# Teams bot is a possible later option only (section 5.5). |
| D2 | Sender blocking: automate or manual? | **Manual in v1.** The Teams card gives the approver a clear one-step instruction and a direct link to the Tenant Allow/Block List. A PowerShell function for Exchange is an optional later phase (section 6.5). |
| D3 | Is there an existing test tenant? | **No.** Testing uses a Microsoft 365 developer sandbox or E5 trial tenant where eligible, plus a DryRun pilot in each client tenant with a scoped pilot group (sections 12.1 and 13). |
| D4 | Can the self-hosted runners deploy to Azure? | **Yes, confirmed.** Removed as a risk. |
| D5 | One client or reusable? | **Reusable kit for Microsoft clients.** One codebase, versioned releases, per-client parameter and config files, one deployment per client tenant, no shared runtime across clients (sections 11, 12 and 16). |

Also decided on 17 Nov 2026:

- **D6 Threat intel sources.** Enrichment uses only threat intelligence already inside Defender and Sentinel: Sentinel threat intelligence (the `ThreatIntelIndicators` table and its connectors, including the Microsoft Defender Threat Intelligence connector), Defender XDR custom indicators, Defender verdicts, Advanced Hunting, and MDTI features where the client is licensed. No third-party or free external feeds (section 5.4).
- **D7 Default quick wins.** The kit ships a default set of low-risk automations enabled for every client, phishing first (section 7). All start in DryRun.
- **D8 Provider-neutral (17 Nov 2026).** The design carries no MSP branding and lives in its own private repo, `jusso-dev/sentinel-soar-kit`.

## 1. Purpose and scope

The MSP's Microsoft-only clients run Microsoft Sentinel, Defender XDR (Defender for Endpoint, Defender for Office 365, Defender for Identity, Defender for Cloud Apps), Entra ID, Intune and Microsoft 365. They want incidents handled faster and more consistently without buying a separate SOAR product. In this document "the client" means any one of them.

This document describes a small, code-first SOAR kit that the MSP (the operator) builds once and deploys, per client, into each client's own tenant. It uses what Microsoft already ships for orchestration and puts our response logic in C#.

In scope:

- Sentinel automation rules for triage, assignment and tagging.
- A default set of quick-win automations enabled for every client (section 7).
- A C# Azure Functions app (the **responder**) holding all response logic.
- Thin Logic Apps that exist only because Sentinel needs a playbook to start automation.
- Human approval in Teams for disruptive actions.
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
2. All response logic in version-controlled, unit-tested C#. No business logic in Logic App designers.
3. Least privilege. One managed identity per role, no client secrets, no stored passwords.
4. Every automated action is logged to Sentinel with who, what, why and the result.
5. Automation can never disable a break-glass or admin account, or isolate a protected server.
6. Low cost. A small client should pay tens of dollars a month for the automation layer, not hundreds.
7. Reusable. One versioned kit, per-client config, one isolated deployment per client tenant.

### Non-goals

- Replacing Defender XDR AIR or attack disruption. Those stay on and do the endpoint and email work they already do well.
- Fully autonomous response for high-impact actions. Version 1 keeps a human in the loop for isolation, account disable and user escalation. The one exception is soft deleting email that Defender has already judged malicious (quick win 7.1), which is recoverable.
- A UI. Analysts work in the Defender portal and Teams.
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
| 1 | Triage: noise suppression | Incident created, title in known-benign list | Tag `auto-closed-benign`, close as Benign Positive |
| 10 | Triage: high severity | Incident created, severity High | Assign to on-call owner, tag `sev-high`, run `la-notify` |
| 20 | Triage: medium | Incident created, severity Medium | Tag `sev-medium`, run `la-notify` (business hours only, handled in code) |
| 50 | Compromised user | Incident created, contains Account entity and title or product matches identity alerts | Run `la-respond-user` |
| 51 | Compromised device | Incident created, contains Host entity, source MDE, severity Medium or above | Run `la-respond-device` |
| 52 | Phishing | Incident created, source MDO, title matches phishing or user-reported message alerts | Run `la-respond-email` |
| 53 | Known-bad indicator | Incident created, contains IP, URL or FileHash entity | Run `la-respond-ioc` |

The conditions are deliberately loose. The responder makes the real decision in code, where it can be tested. The quick wins in section 7 add a few more rules and analytics rules; all are templated and switched per client in config.

### 5.2 Thin Logic App triggers

One Consumption Logic App per playbook type, all from the same Bicep template. Each one has exactly:

1. Trigger: **Microsoft Sentinel incident** (connector authenticated with the Logic App's system-assigned managed identity).
2. Action: **HTTP POST** to `https://<func>.azurewebsites.net/api/incidents/{playbookType}`, authentication *Managed identity*, audience = the Function app's Entra app ID URI. Body is the trigger payload unchanged.
3. Response handling: fail the run if the Function doesn't return 202, so failed runs show in Sentinel and raise an alert (section 14).

No conditions, loops or variables. If someone wants to add logic to a Logic App, it goes in C# instead.

Why one per type rather than one generic Logic App: automation rules pick a playbook by name, and separate apps give per-type run history and let us disable one type without touching the rest.

When the client's incidents fully move to the "case" model, we may need to switch the trigger to the Defender SOC case trigger. The Function contract stays the same; only the Logic App template changes. **To verify** timing against the [run playbooks page](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks).

### 5.3 Responder Function app

- C# on the .NET isolated worker model, Azure Functions **Flex Consumption** plan.
- **Durable Functions** for anything that waits (approvals, polling a machine action until it completes).
- HTTP triggers protected by App Service Authentication (Entra). Only the Logic App managed identities and the approval callback are allowed callers, enforced by an app role check in code as well as Easy Auth.
- One user-assigned managed identity for outbound calls (see section 8).
- Action library: each response is a class implementing `IResponseAction` (section 10).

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
| File prevalence and first-seen | Advanced Hunting (`DeviceFileEvents`) | Device response decisions |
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
- Timeout: 30 minutes for High, 4 hours for Medium. On timeout the orchestration takes no action, comments on the incident and pages on-call.

### 5.6 Incident write-back

Every orchestration ends by updating the incident:

- Comment with enrichment, decision, actions taken and links to the Defender action centre.
- Tags: `soar-actioned`, `soar-approved-by:<upn>`, `soar-skipped:<reason>`, `soar-failed`.
- Close only for the noise-suppression path. The responder never closes a true positive by itself in v1.

Write-back uses the Sentinel incidents ARM API, for example incident comments at api-version 2025-09-01 ([Microsoft Learn](https://learn.microsoft.com/en-us/rest/api/securityinsights/incident-comments?view=rest-securityinsights-2025-09-01)). Graph `security/incidents` is an alternative once all incidents live in the Defender portal. **To verify** which gives better parity for Defender-originated incidents after the move.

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
| Actions | `POST /api/machines/{id}/runAntiVirusScan`, `.../collectInvestigationPackage`, `.../isolate`, `.../restrictCodeExecution` on `api.security.microsoft.com` ([isolate](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine), [scan](https://learn.microsoft.com/en-us/defender-endpoint/api/run-av-scan), [package](https://learn.microsoft.com/en-us/defender-endpoint/api/collect-investigation-package), [restrict](https://learn.microsoft.com/en-us/defender-endpoint/api/restrict-code-execution)). Poll the returned machine action until it completes. |
| Permissions | WindowsDefenderATP app roles: `Machine.Read.All`, `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution` |
| Rollback | `.../unisolate` and `.../unrestrictCodeExecution` ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/unrestrict-code-execution)). The approval card for isolation includes a "release" follow-up. |
| Notes | Isolation API limit is 100 calls a minute and 1,500 an hour. Devices behind a full-tunnel VPN lose contact with MDE once isolated, so the card warns when the device's last IP looks like the VPN range. Before acting, check for an existing pending or completed isolation so we don't stack actions on top of attack disruption. |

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

Each quick win can be turned off per client in `clients/<name>/soar.config.json` (section 11).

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
3. **Find every copy.** Query `EmailEvents` for the same `NetworkMessageId`, and for "near copies" (same sender, same subject, same URL domain or same attachment hash) across the last 7 days. Exclude anything already removed, using `EmailPostDeliveryEvents` to spot ZAP and manual removals.
4. **Decide:**
   - **Malicious verdict from Defender** (Phish, Malware or high confidence phish in `ThreatTypes`, or AIR verdict malicious): **auto soft delete** all copies with Graph `analyzedEmails/remediate`, `action: softDelete` ([Graph](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-remediate?view=graph-rest-1.0)). Recoverable, low risk.
   - **Suspicious but not confirmed** (user reported, TI match, failed authentication, but no malicious Defender verdict): **approval-gated** soft delete via Teams.
   - **Clean** (AIR or Defender verdict clean, no TI match, authentication passes, no clicks on flagged URLs): tag `soar-clean`, add the evidence comment and **close as false positive** (classification: False Positive, or Benign Positive for a legitimate bulk sender). In `ApprovalOnly` mode, the close itself is a one-click card instead.
5. **Check who clicked.** Query `UrlClickEvents` for every URL in the message (and the near copies) since delivery: who clicked, when, the action (allowed, blocked, clicked through a warning) and the device. Join `DeviceNetworkEvents` where MDE is present for clicks outside Safe Links.
6. **Escalate users who clicked a malicious or suspicious URL, or opened a flagged attachment.** **All approval-gated**, one card per user:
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
| What | Automation rules assign High to on-call and tag by severity and source. Teams card for High at any time and Medium in business hours. |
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
| What | On Defender or Defender for Cloud Apps alerts for suspicious inbox rules, forwarding or manipulation (for example after a risky sign-in): list the user's rules, show the suspicious one on the card, and delete it on approval. Notify the user's manager if the client wants. |
| Value | High. Forwarding rules are the classic business email compromise foothold. |
| Risk | Low to medium. Deleting a legitimate rule annoys a user but is easy to recreate. |
| Mode | Approval (remove rule), Auto (notify) |
| How | Graph `DELETE /users/{id}/mailFolders/inbox/messageRules/{ruleId}` ([Graph](https://learn.microsoft.com/en-us/graph/api/messagerule-delete?view=graph-rest-1.0)). Needs `MailboxSettings.ReadWrite`, which is tenant-wide unless restricted, so limit it with Exchange RBAC for Applications if possible (**to verify**). Mailbox-level SMTP forwarding (`ForwardingSmtpAddress`) and rules hidden from Graph need Exchange PowerShell; those stay manual with the exact command on the card. |
| Licence | Defender for Office 365 or Defender for Cloud Apps for the alerts |

### 7.7 Break-glass account sign-in: page immediately

| | |
|---|---|
| What | Sentinel analytics rule on any sign-in by an account in `SOAR-Protected-Identities` tagged as break-glass. Creates a High incident, posts a priority Teams card and pages the MSP on-call. Takes no action on the account. |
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
| What | Timer-triggered Function every Monday 8:00am client local time. Posts a Teams card and emails a short report: incidents by severity, actions taken, approvals and timeouts, failures, skipped-protected count, mean time to contain, rules still in DryRun, and any connector or Logic App connection health problems. |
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
| `la-*` Logic Apps | System-assigned MI (one per app) | Client sub | **Microsoft Sentinel Responder** on the workspace ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/automation/authenticate-playbooks-to-sentinel)); Entra app role `Responder.Invoke` on the Function app registration | Read incident from trigger, call the Function |
| Sentinel service | Microsoft-managed | Client tenant | **Microsoft Sentinel Automation Contributor** on `rg-soar-prod` | Lets automation rules run the playbooks ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/create-manage-use-automation-rules)) |
| `id-soar-responder` | User-assigned MI | Client sub | Graph: `User.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `ThreatHunting.Read.All` (Advanced Hunting, including email and click tables), `User.RevokeSessions.All`, `User.EnableDisableAccount.All`, `IdentityRiskyUser.ReadWrite.All`, `SecurityAnalyzedMessage.ReadWrite.All`, `MailboxSettings.ReadWrite` (quick win 7.6, scoped with RBAC for Applications where possible), `DelegatedPermissionGrant.ReadWrite.All` (quick win 7.9). Each Graph role is only granted if the client's config enables the quick win that needs it. WindowsDefenderATP: `Machine.Read.All`, `Machine.Scan`, `Machine.CollectForensics`, `Machine.Isolate`, `Machine.RestrictExecution`, `Ti.ReadWrite.All`. Azure: Microsoft Sentinel Responder on workspace, Log Analytics Reader on workspace (KQL on `ThreatIntelIndicators`, `ThreatIntelObjects`, `SigninLogs` and audit tables), Monitoring Metrics Publisher on the audit DCR, Key Vault Secrets User on the vault, Storage Table Data Contributor on the state account | All response actions |
| `id-soar-exo` (optional, later phase, D2) | User-assigned MI | Client sub | `Exchange.ManageAsApp` plus the narrowest Exchange role that allows TABL changes (**to verify**) | Sender block only |
| `la-approval` Teams connection | Licensed service account `svc-soar-teams` | Client tenant | Member of the SOC Teams channel only. No admin roles. Excluded from automation (section 9). | Post approval cards |
| `gh-deploy-<client>` | App registration with GitHub OIDC federated credential, one per client | That client's tenant | Contributor on `rg-soar-prod`; Microsoft Sentinel Contributor on the workspace; Role Based Access Control Administrator on `rg-soar-prod` with a condition limiting it to the roles above (**to verify** condition syntax for these roles) | CI/CD deploy, no secrets |
| MSP engineers | Azure Lighthouse delegation | MSP tenant | See section 12.3 | Operate and support |

Notes:

- Graph and WindowsDefenderATP app roles are assigned to the managed identity's service principal through `appRoleAssignments` (scripted, since Bicep's Graph extension support for app role assignments on managed identities needs checking; **to verify** the Microsoft Graph Bicep extension covers this).
- `User.EnableDisableAccount.All` alone can't disable accounts holding privileged admin roles; that needs higher privilege. We don't grant it. That platform limit is a second layer under our own protected-identity check. **To verify** the exact behaviour for app-only calls against the [user update permissions notes](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0).
- If the client enables Defender XDR Unified RBAC, check that app-only tokens for the WindowsDefenderATP API still honour device group scoping. **To verify.**

## 9. Security design

### 9.1 Least privilege and secrets

- Managed identities everywhere. No client secrets, certificates or passwords in code, config or pipelines.
- Key Vault (RBAC mode, purge protection on) holds only what can't be a managed identity: for example, an optional TI provider API key. The Function reads it through Key Vault references in app settings.
- Function app: HTTPS only, TLS 1.2 minimum, FTP and basic publishing credentials disabled, Easy Auth required on all HTTP triggers.
- Storage: shared key access disabled, Function uses identity-based connections.
- Public network access left on in v1 for cost and simplicity (Flex Consumption VNet integration is available if the client wants private endpoints later).

### 9.2 Protected identities and devices (break-glass rules)

Automation must never act on these. The guard runs inside every action, not just at the orchestration start, so a new action can't skip it.

A user is protected if **any** of these are true:

- Member (direct or transitive) of the Entra group `SOAR-Protected-Identities` (break-glass accounts, MSP admin accounts, service accounts such as `svc-soar-teams`).
- Holds any active or eligible directory role on the protected roles list (Global Administrator, Privileged Role Administrator, Security Administrator, Exchange Administrator and so on). Checked live through Graph, not cached for more than 5 minutes.
- UPN matches a configured pattern, for example `breakglass*@` or `*-admin@`.

A device is protected if it has the MDE tag `soar-no-isolate`, sits in a protected device group (domain controllers, servers running business-critical apps), or is on the configured list.

When a protected target is hit, the responder skips the action, tags the incident `soar-skipped:protected`, and posts a High card to Teams so a human looks immediately.

Match these in Defender XDR attack disruption exclusions too, so Microsoft's automation also leaves break-glass accounts alone ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption-exclusions)). Microsoft recommends against broad exclusions, so we keep the list short: break-glass accounts and named critical servers only.

### 9.3 Kill switch

Three levels, fastest first:

1. **App setting** `Soar__Mode` = `Enforce` | `ApprovalOnly` | `DryRun` | `Off`. `DryRun` does enrichment and write-back but calls no response APIs. Changing it restarts the app within seconds. A per-action switch also exists, for example `Soar__Actions__IsolateDevice__Enabled=false`.
2. **Disable the automation rules** (one command in the runbook, or Bicep with `enabled: false`).
3. **Disable the Logic Apps.**

New deployments go to production in `DryRun` for at least a week before `ApprovalOnly`.

### 9.4 Idempotency and loops

- Idempotency key: `sha256(incidentArmId + actionName + targetId)`, stored in Table Storage with the result. A repeat call (Logic App retry, incident update re-trigger) returns the stored result and does nothing.
- Durable orchestration instance ID = incident ARM ID + playbook type, so the same incident can't start two parallel orchestrations of the same type.
- Before calling Defender, check for an existing pending machine action of the same type on the device.
- The responder's own incident updates are tagged, and automation rules exclude incidents tagged `soar-*` from "incident updated" triggers so we don't loop.

### 9.5 Audit logging

Each action writes one row to a custom table `SoarAudit_CL` in the client's Sentinel workspace through the Logs Ingestion API and a DCR:

`TimeGenerated, IncidentId, Playbook, Action, Target, Mode, Decision, ApprovedBy, Result, ErrorCode, CorrelationId, IdempotencyKey, DurationMs, GitSha`

The same correlation ID flows into Application Insights traces, so a failed action can be traced end to end. Also keep Entra audit logs and Defender action centre history as independent records of what the identity did.

A Sentinel analytics rule on `SoarAudit_CL` alerts on: any action against a protected target (should be zero), more than N disables or isolations an hour (runaway automation), and failures.

### 9.6 Input handling

- Incident payloads are untrusted input. Validate entity formats (UPN, GUID, machine ID, IP, hash) before use.
- Never build KQL by string concatenation with entity values. Use parameterised queries or strict validation.
- Cap fan-out: a single incident can act on at most 5 users, 10 devices and 20 indicators. Beyond that, require approval regardless of type.

## 10. C# code design

### 10.1 Stack

- .NET isolated worker on Azure Functions Flex Consumption. Target the current LTS .NET supported by Flex Consumption at build time (**to verify**, likely .NET 10).
- Durable Functions (isolated) for orchestrations. **To verify** Durable Functions storage provider support on Flex Consumption before committing.
- `Microsoft.Graph` SDK v5 for Graph.
- Typed `HttpClient` for the Defender for Endpoint API and Sentinel ARM calls, with `Microsoft.Extensions.Http.Resilience` (Polly v8) for retries on 429 and 5xx, honouring `Retry-After`.
- `Azure.Identity`: `DefaultAzureCredential` for local dev; in Azure, configure it to use the user-assigned MI (`ManagedIdentityCredential` with the client ID) so it can't silently fall back to another credential.
- `Azure.Monitor.Query` for KQL, `Azure.Monitor.Ingestion` for audit rows, `Azure.Data.Tables` for idempotency.

### 10.2 Project structure

```
src/
  Soar.Responder/                 Function app (triggers, orchestrations, DI wiring)
    Triggers/IncidentHttpTrigger.cs
    Triggers/ApprovalCallbackTrigger.cs
    Orchestrations/IncidentOrchestrator.cs
    Activities/                   Thin wrappers calling IResponseAction
    Program.cs
  Soar.Core/                      No Azure Functions dependency
    Actions/IResponseAction.cs
    Actions/Users/RevokeSessionsAction.cs
    Actions/Users/DisableUserAction.cs
    Actions/Users/ConfirmCompromisedAction.cs
    Actions/Devices/IsolateDeviceAction.cs
    Actions/Devices/RunAvScanAction.cs
    Actions/Devices/CollectPackageAction.cs
    Actions/Indicators/BlockIndicatorAction.cs
    Actions/Email/SoftDeleteEmailAction.cs
    Guards/ProtectedIdentityGuard.cs
    Guards/ProtectedDeviceGuard.cs
    Guards/AllowlistGuard.cs
    Decisions/DecisionEngine.cs   Rules: auto, approval or skip
    Enrichment/
    Model/IncidentContext.cs
  Soar.Clients/                   Defender, Graph, Sentinel, Teams card builders
tests/
  Soar.Core.Tests/                xUnit, fakes for every client
  Soar.Responder.Tests/           Orchestration tests
  fixtures/incidents/*.json       Real (sanitised) trigger payloads
```

### 10.3 Core interfaces

```csharp
public enum ActionMode { Auto, RequiresApproval }

public interface IResponseAction
{
    string Name { get; }                       // "isolate-device"
    ActionMode DefaultMode { get; }
    TargetKind TargetKind { get; }             // User, Device, Indicator, Email

    Task<GuardResult> CheckGuardsAsync(ActionRequest request, CancellationToken ct);
    Task<ActionResult> ExecuteAsync(ActionRequest request, CancellationToken ct);
    Task<ActionResult> RollbackAsync(ActionRecord record, CancellationToken ct);
}

public sealed record ActionRequest(
    string IncidentArmId,
    string TargetId,
    string Reason,
    string? ApprovedBy,
    string CorrelationId);
```

A base class handles the shared steps so each action only implements the API call:

```csharp
public abstract class ResponseActionBase : IResponseAction
{
    // 1. Kill switch and per-action switch
    // 2. Idempotency lookup
    // 3. Guards (protected identity/device, allowlist, fan-out cap)
    // 4. DryRun short-circuit
    // 5. ExecuteCoreAsync
    // 6. Audit row + incident comment
    protected abstract Task<ActionResult> ExecuteCoreAsync(ActionRequest r, CancellationToken ct);
}
```

### 10.4 Testing in code

- Unit tests for every action against fake clients, including: protected target is refused, DryRun calls nothing, a repeat call is a no-op, 429 is retried, and approval by the subject is rejected.
- `DecisionEngine` tests driven by fixture incidents, so a rule change shows exactly which incidents change outcome.
- Contract tests for the Logic App payload shape, using captured trigger payloads.

### 10.5 Local development

- `func start` with Azurite for storage, `DefaultAzureCredential` signed in as a developer in the dev tenant (section 12.1).
- `Soar__Mode=DryRun` by default in `local.settings.json` (git-ignored; a `local.settings.sample.json` is committed).
- A `tools/replay` console app that posts a fixture incident to the local Function, so the whole flow runs without Sentinel.

## 11. Infrastructure as code and repo layout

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
      functionApp.bicep           Flex Consumption plan, app, Easy Auth, settings
      identity.bicep              User-assigned MIs
      keyVault.bicep
      storage.bicep
      monitoring.bicep            App Insights (workspace-based), alerts
      auditTable.bicep            SoarAudit_CL table, DCE, DCR
      logicAppTrigger.bicep       Reused for each la-respond-* app
      logicAppApproval.bicep
      sentinelAutomationRules.bicep
      sentinelAnalyticsRules.bicep  Quick wins 7.7, 7.8, 7.9 and audit alerts
      rbac.bicep                  Azure role assignments
    lighthouse/
      delegation.bicep            Azure Lighthouse offer, same for every client
  clients/
    _template/                    Copied for each new client
      params.prod.bicepparam      Subscription, region, workspace ID, names
      params.pilot.bicepparam     Optional: same tenant, pilot scope
      soar.config.json            Protected accounts and groups, protected devices,
                                  approver group, Teams team and channel IDs,
                                  allowlists, known-benign rules, quick-win toggles,
                                  business hours and time zone, licence flags
      ONBOARDING.md               Filled-in questionnaire and checklist (section 17)
    <client-short-name>/          One folder per client, same shape
  scripts/
    Grant-AppRoles.ps1            Graph + WindowsDefenderATP app roles on the MI
    New-ProtectedGroups.ps1       SOAR-Protected-Identities, SOAR-Approvers
    Set-KillSwitch.ps1
    Test-ClientConfig.ps1         Validates soar.config.json against the schema
  schemas/
    soar.config.schema.json
  src/                            (section 10.2)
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
- **Client config holds IDs, not secrets.** Group object IDs, channel IDs and subscription IDs are not sensitive enough to need Key Vault, but the repo stays private.
- **Licence flags** in config (for example `defenderForOffice365Plan: 2`, `entraIdP2: true`) switch quick wins and enrichment fields on or off, so one release works for clients on different licences.

## 12. CI/CD and environments

### 12.1 Environments

There is no existing test tenant (decision D3). Environments:

| Environment | Where | Purpose |
|---|---|---|
| `dev` | A Microsoft 365 E5 developer sandbox or E5 trial tenant, plus a pay-as-you-go Azure subscription for Sentinel and the kit resources | Kit development and end-to-end tests before a release |
| `<client>-pilot` (optional) | The client's own tenant, same resource group as prod, pilot scope in config | First deployment at each client: DryRun, then actions only against a pilot group |
| `<client>-prod` | The client's own tenant | Normal running |

**Getting a dev tenant.** Options, cheapest first:

1. **Microsoft 365 E5 developer sandbox.** Free, 25 user licences, E5 features. Eligibility is limited: Visual Studio Professional or Enterprise (standard, not monthly) subscribers, ISV Success members, or companies in eligible tiers of the Microsoft AI Cloud Partner Program. With Visual Studio it renews for the life of the subscription; joined directly, it lasts up to 90 days ([Microsoft Learn](https://learn.microsoft.com/en-us/office/developer-program/join-with-visual-studio), [FAQ](https://learn.microsoft.com/en-us/office/developer-program/microsoft-365-developer-program-faq)). Developer subscriptions are for development only and can be revoked if used otherwise. **To verify** whether the MSP qualifies through its partner programme tier or a Visual Studio subscription.
2. **Microsoft 365 E5 trial tenant.** Microsoft's Defender XDR trial lab guide sets one up with 25 licences "for a month" ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/setup-m365deval)), while the general trial terms say 90 days ([Microsoft Learn](https://learn.microsoft.com/en-us/legal/microsoft-365/microsoft-365-trial)). Fine for a burst of testing, not for an ongoing dev environment. **To verify** the current trial length in Australia.
3. **Cheapest paid option.** A small permanent tenant with a few Microsoft 365 E5 or Defender Suite licences. More cost, no expiry worries.

Sentinel runs in an Azure subscription, so any of these also needs an Azure subscription linked to the dev tenant. **To verify** the current Sentinel free trial terms for new workspaces.

**Pilot in the client tenant.** Microsoft itself recommends piloting Defender in the production tenant, because a trial lab has no real threats and its settings can't be moved across ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/pilot-deploy-overview)). The same applies here. Every client starts with:

1. `Soar__Mode=DryRun` for at least one week. Real incidents, full enrichment, write-back and audit, no response API calls.
2. Then `ApprovalOnly`, with `pilot.scope` in config limiting actions to a pilot group of named test users (an Entra group) and test devices (an MDE tag). Anything outside the pilot scope stays DryRun.
3. Then pilot scope removed and the agreed Auto actions moved to `Enforce`.

### 12.2 GitHub Actions

The repo is private, and all jobs use self-hosted runners registered to this repo: `runs-on: [self-hosted]`. The runners are confirmed able to deploy to Azure (decision D4). GitHub-hosted runners are not used.

**`ci.yml`** (pull requests):

1. `dotnet build` and `dotnet test` with coverage.
2. `az bicep build` and `az bicep lint` on `infra/`.
3. Validate every `clients/*/soar.config.json` against the schema.
4. `what-if` against `dev`.
5. Dependency and secret scanning.

**`release.yml`** (tag `vX.Y.Z` on `main`):

1. Build and test.
2. Deploy to `dev` and run the end-to-end suite (section 13).
3. Publish the Function zip, compiled Bicep (ARM JSON) and Logic App templates as release assets. Each client deploys a specific release, never `main`.

**`deploy-client.yml`** (manual dispatch with inputs `client` and `version`, or a push that changes `clients/<name>/`):

1. Uses a GitHub environment per client: `<client>-pilot` and `<client>-prod`. Each environment holds that client's tenant ID, subscription ID and deploy identity client ID as environment variables, and has required reviewers. No secrets are stored.
2. Sign in with `azure/login` using GitHub OIDC and the federated credential on that client's `gh-deploy-<client>` app registration, which lives in the client's tenant and only has rights on that client's resource group. A job for client A physically can't touch client B.
3. Download the requested release assets, deploy Bicep with `clients/<client>/params.<env>.bicepparam`, publish the Function package, push config to app settings.
4. Run `scripts/Grant-AppRoles.ps1` idempotently. The first run at each client needs a client admin to grant consent (section 12.3).
5. Smoke test: post a fixture incident with DryRun forced and check the audit row arrives in that client's workspace.

A matrix job can roll a release out to several clients, but each client is a separate job with its own environment approval. Clients can sit on different versions; `clients/<name>/VERSION` records which release each one runs.

Self-hosted runners need the .NET SDK, Azure CLI with Bicep, PowerShell 7 and the Functions Core Tools. They must not keep cached Azure credentials between jobs, because one runner serves several clients.

### 12.3 Access to client tenants: Azure Lighthouse

Azure Lighthouse fits the Azure side (Sentinel workspace, resource group, Logic Apps, Function app), and it suits a multi-client kit well: MSP engineers see every client's delegated subscriptions from the MSP tenant.

- The same `infra/lighthouse/delegation.bicep` offer goes to every client, so access is consistent.
- Suggested authorisations: Microsoft Sentinel Contributor and Logic App Contributor for engineers, Reader for wider staff, Contributor on `rg-soar-prod` for the small deploy group.
- Lighthouse can't hand out Owner, and User Access Administrator is only allowed for assigning listed roles to managed identities in the client tenant, through `delegatedRoleDefinitionIds` ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/lighthouse/concepts/tenants-users-roles)). We list Microsoft Sentinel Responder and Microsoft Sentinel Automation Contributor there so the MSP can wire playbook identities without client admin help.

Lighthouse does **not** cover Entra ID, Graph consent or the Defender portal. For those:

- Graph and WindowsDefenderATP app role grants need a client Privileged Role Administrator or Global Administrator once, at onboarding (scripted for them to run, or run with them).
- For Defender portal access, use GDAP through Partner Center, or a small number of client-tenant accounts for MSP staff with PIM. Record which per client in `ONBOARDING.md`.

## 13. Testing approach

| Layer | How |
|---|---|
| Unit | xUnit on `Soar.Core`, run in CI |
| Config | Schema validation of every client config; tests that each licence flag combination produces a valid deployment |
| Orchestration | Durable Functions tests with fake activities |
| Integration (`dev`) | `tools/replay` posts fixture incidents to the deployed dev app; assert audit rows and incident comments |
| End to end (`dev`) | Raise real alerts on test devices with the MDE detection test command, plus Defender for Office 365 Attack simulation training for phishing ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/attack-simulation-training-get-started)). Confirm automation rules fire, Logic Apps run and actions land. Run before every release. |
| Safety (`dev`) | Tests that try to act on a break-glass account, a Global Administrator and a protected device; all must be refused. Run before every release. |
| Client pilot | DryRun week, then ApprovalOnly against the pilot group, then full scope (section 12.1). A short attack simulation phishing campaign to the pilot group exercises quick win 7.1 for real. |
| Production | Review the audit table weekly in the first month at each client, then via the weekly report (7.11). |

We believe the old Defender for Endpoint "evaluation lab" is no longer offered, so we plan on our own test VMs in the dev tenant. **To verify** both points, and current Microsoft guidance for simulated MDE alerts, before building the test plan.

## 14. Operations

### Monitoring and alerts

- Application Insights (workspace-based, into the client's workspace) for traces, dependencies and failures.
- Azure Monitor alerts to the MSP on-call channel for: Logic App run failures (any), Function exceptions above a threshold, approval timeouts, and zero responder invocations in 24 hours when incidents exist (broken wiring).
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

## 15. Cost estimate

Rough, per client deployment, for a small client handling up to a few hundred incidents a month. Excludes Sentinel ingestion and licences, which the client already pays. All figures are estimates in USD and need checking against the [Azure pricing calculator](https://azure.microsoft.com/en-us/pricing/calculator/) for the client's region before quoting.

| Item | Basis | Estimate per month |
|---|---|---|
| Function app (Flex Consumption) | Free grant of 250,000 executions and 100,000 GB-s per subscription per month on on-demand meters ([Azure pricing](https://azure.microsoft.com/en-us/pricing/details/functions/)) | Likely $0 to $5 |
| Logic Apps (Consumption) | First 4,000 built-in actions free, then $0.000025 per action ([Azure pricing](https://azure.microsoft.com/en-us/pricing/details/logic-apps/)). Sentinel and Teams connector calls are billed at the standard connector rate, which is higher (**to verify** current rate). | Under $5 |
| Storage account | Durable state, idempotency table | Under $2 |
| Key Vault | A few thousand operations | Under $1 |
| Application Insights and `SoarAudit_CL` | Ingested into the Sentinel workspace; small volume, but billed at the client's Sentinel rate | $5 to $20, depending on retention and tier |
| **Total (estimate)** | | **Roughly $10 to $35** |

The biggest cost lever is log volume. Set App Insights sampling and keep audit rows small.

## 16. Phased rollout

Two tracks: building the kit once, then onboarding each client.

### Kit build

| Phase | Scope | Exit criteria |
|---|---|---|
| K0. Dev environment (1 week) | Dev tenant (section 12.1), Azure subscription, Sentinel workspace, a few test VMs and mailboxes | Defender alerts and Sentinel incidents flowing in dev |
| K1. Foundation, release 0.1 (1 to 2 weeks) | Repo, CI/CD on self-hosted runners, Bicep, client config schema, responder with enrichment and write-back, quick wins 7.2, 7.3, 7.7, 7.8, 7.11 | Every dev incident gets an enrichment comment and correct tags; break-glass rule pages |
| K2. Phishing, release 0.2 (2 weeks) | Quick win 7.1 end to end, Teams approval flow | Attack simulation campaign in dev handled correctly in DryRun and Enforce |
| K3. Identity and device, release 0.3 (2 weeks) | Quick wins 7.4, 7.5, 7.6 and playbooks 6.2 to 6.4 | End-to-end and safety tests pass |
| K4. Release 1.0 (1 week) | Quick wins 7.9 and 7.10, onboarding checklist, runbook, docs | First client onboarded on release 1.0 |
| Later | Optional PowerShell function for sender block and mailbox forwarding (D2); C# Teams bot only if needed (D1); MFA fatigue template | As needed |

### Per-client onboarding (about 3 to 4 weeks elapsed, little effort)

| Step | Scope | Exit criteria |
|---|---|---|
| C0. Questionnaire and access (week 1) | Section 17 questionnaire, Lighthouse offer accepted, GDAP or accounts for Defender, admin consent for app roles, protected and approver groups, attack disruption exclusions for break-glass, `clients/<name>/` created | Checklist complete |
| C1. Deploy in DryRun (week 1 to 2) | Deploy the current release, all quick wins enabled in DryRun | A week of real incidents with correct enrichment and "would have done" audit rows, reviewed with the client |
| C2. Pilot (week 2 to 3) | `ApprovalOnly` against the pilot group; a short phishing simulation to pilot users | Approvers have used the Teams cards; no guard failures |
| C3. Full scope (week 3 to 4) | Remove pilot scope; move agreed Auto actions (phishing soft delete on malicious verdict, scan and collect, clean close) to `Enforce` | Client sign-off |
| C4. Tune (ongoing) | Monthly audit review, move more actions to Auto based on data, upgrade to new kit releases | Agreed quarterly |

## 17. Per-client onboarding questionnaire and checklist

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
- [ ] Release deployed in DryRun, admin consent granted for app roles
- [ ] Smoke test passed, first audit row seen
- [ ] DryRun review done, pilot started, full scope signed off

## 18. Items to verify before build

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
- Current LTS .NET and Durable Functions support on Flex Consumption.
- Logic Apps standard connector price per call.

Testing:

- Whether the MSP qualifies for the Microsoft 365 E5 developer sandbox (partner tier or Visual Studio subscription).
- Current Microsoft 365 E5 trial length in Australia, and Sentinel free trial terms.
- Whether the MDE evaluation lab is really gone, and current Microsoft guidance for generating test MDE alerts.
