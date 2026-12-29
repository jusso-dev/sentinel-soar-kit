# Developer guide

## Prerequisites

- .NET 10 SDK (`global.json` pins 10.0.400 or later feature band)
- PowerShell 7.4+ for `scripts/`
- For running the Function app locally: Azure Functions Core Tools **4.16 or later** and Azurite
- For the Aspire harness: Docker (any context; name it explicitly) and the Aspire 17 CLI bundle (`dotnet run` on the AppHost fetches it on first use)
- For `scripts/`: Pester 5.9+, PSScriptAnalyzer, Microsoft.Graph.Authentication 2.41+
- For `infra/`: Bicep CLI 0.45+ (`az bicep install`)

Core Tools version matters. Older builds (for example 4.0.7030) start the host but every Durable orchestration aborts with `TypeLoadException: Microsoft.Azure.WebJobs.Host.FunctionTimeoutAbortException`. If your installed `func` is older, use `npx azure-functions-core-tools@4 start` instead. If `npx` says it can't find `func`, its installer stopped before it had unpacked everything, which it does on some new versions of Node: use an LTS version, or install the tools another way (`brew tap azure/functions && brew install azure-functions-core-tools@4`).

## Build and test

```sh
dotnet build SentinelSoarKit.slnx                 # warnings are errors
dotnet test --solution SentinelSoarKit.slnx       # all test projects
dotnet test --project tests/Soar.Core.Tests       # one project
dotnet test --project tests/Soar.Core.Tests --coverage --coverage-output-format cobertura --coverage-output core.cobertura.xml
```

Scripts and infra:

```sh
pwsh -c 'Invoke-Pester scripts/tests -Output Detailed'
pwsh -c 'Invoke-ScriptAnalyzer -Path scripts -Recurse'
az bicep build --file infra/main.bicep --stdout > /dev/null && az bicep lint --file infra/main.bicep   # without --stdout it leaves main.json behind
az bicep build-params --file clients/_template/params.prod.bicepparam --stdout > /dev/null
actionlint .github/workflows/*.yml
```

JSON playbooks and the builder page:

```sh
dotnet run --project tools/soar -- check             # every playbook, client list and playbook test
dotnet run --project tools/soar -- check --json      # the same as JSON, for scripts (exit code 1 when something fails)
dotnet run --project tools/soar -- catalog           # after changing PlaybookActions or PlaybookFacts
dotnet build tools/soar -c Release && node --test studio/logic.test.js
```

Tests use xUnit v3 on Microsoft.Testing.Platform (`global.json` opts `dotnet test` into it). Coverage files land in `TestResults/`. Give each project its own `--coverage-output` name; with `--solution` they overwrite one another.

## Code map

| Concept | Type |
|---|---|
| Kill switch, per-action switches, guards config | `Soar.Core.Options.SoarOptions` (section `Soar`) |
| One response action | `IResponseAction`, derived from `ResponseActionBase` |
| Shared action pipeline | `ResponseActionBase.ExecuteAsync` |
| What to do for an incident | `DecisionEngine.Plan` returns a `ResponsePlan` of `PlannedStep`s |
| How mode and planned mode combine | `ModePolicy.Resolve`; `ModePolicy.Cap` for a JSON playbook's own mode |
| JSON playbooks: reading, matching, planning | `Soar.Core.Playbooks`: `PlaybookReader`, `PlaybookTrigger`, `PlaybookPlanner` |
| Everything a JSON playbook can use | `PlaybookActions.All`, `PlaybookFacts.All` |
| Where the responder gets them | `IPlaybookSource`: `BlobPlaybookSource` in Azure, `FolderPlaybookSource` locally |
| Undo | `UndoPlanner`, `IActionHistory` |
| The `soar` tool | `tools/soar` |
| Orchestration logic | `IncidentWorkflow.RunAsync` over `IWorkflowOperations` |
| Activity bodies | `WorkflowServices` |
| Durable wiring | `Soar.Responder.Orchestrations.IncidentOrchestrator`, `Activities.SoarActivities` |
| HTTP intake | `Soar.Responder.Intake.IncidentIntake` |
| Local harness (Aspire) | `src/Soar.AppHost/AppHost.cs`, `LocalResponderSettings` |

### Modes

| `Soar__Mode` | Auto step | Approval step | Write-back |
|---|---|---|---|
| `Off` | not run | not run, no card | none |
| `DryRun` (default) | pipeline runs, no API call | pipeline runs, no API call, no card | comment and `soar-dryrun` tag |
| `ApprovalOnly` | on the card | on the card | yes |
| `Enforce` | runs | on the card | yes |

DryRun still runs the guards, so a "would have done" audit row is honest about what would have been refused.

### Adding an action

The full guide, including new playbooks and enrichment sources and the starter templates in `templates/`, is [extending.md](extending.md). In short:

1. Add a name to `ActionNames`.
2. Add a class deriving from `ResponseActionBase` (or `UserActionBase` / `DeviceActionBase` to get the right guard). Implement `CheckGuardsAsync`, `ExecuteCoreAsync` and, if the API allows, `RollbackCoreAsync`. Don't add your own kill switch, idempotency or audit; the base class does that.
3. Register it in `Soar.Core.ServiceCollectionExtensions` and in `tests/Soar.Testing/Kit.cs`.
4. Add the config key to the `actions` pattern in `schemas/soar.config.schema.json` (`ClientConfigTests` fails until you do).
5. Plan it in `DecisionEngine` and update the snapshot test in `DecisionEngineTests` on purpose.
6. Tests: success, rollback, protected target refused, DryRun calls nothing.

Anything that crosses a Durable boundary must round-trip through System.Text.Json. Enums carry `[JsonConverter(typeof(JsonStringEnumConverter<T>))]` because the Durable data converter ignores worker serializer settings. `SerializationContractTests` covers this.

### Fixtures

`tests/fixtures/incidents/*.json` are Sentinel incident trigger bodies, sanitised: documentation IP ranges (RFC 5737), `contoso.com` users and `.example` domains. Every fixture is parsed by `SentinelIncidentParserTests` and appears in the decision snapshot. When you capture a real payload, sanitise it before committing.

## Run with Aspire

`src/Soar.AppHost` runs the whole local stack with one command and the Aspire dashboard:

- **storage**: Azurite in a container, used as the Functions host storage (Durable task hub queues, tables and blobs). Fresh on every run unless `SoarHarness:PersistStorage=true`.
- **responder**: `Soar.Responder` on the Functions host (`func`), with the offline API clients and the same settings as `local.settings.sample.json`. Its logs, traces and metrics go to the dashboard.
- **replay**: `tools/replay`, which waits for the responder, posts one fixture and exits.

```sh
# Name the Docker context explicitly (plain `docker` uses whatever is active). `docker context ls` lists yours:
# desktop-linux for Docker Desktop, orbstack, colima.
export DOCKER_CONTEXT=<your context>

# Core Tools 4.16+ must be the `func` on PATH (see Prerequisites). If yours is older:
export PATH="$(dirname "$(npx -y -p azure-functions-core-tools@4 which func)"):$PATH"

dotnet run --project src/Soar.AppHost                         # https profile (trusted dev cert)
dotnet run --project src/Soar.AppHost --launch-profile http   # plain HTTP on loopback, no cert needed
```

The dashboard URL (with its login token) is printed on start: `https://localhost:17280` or `http://localhost:15280`. Pick another fixture or mode on the command line:

```sh
dotnet run --project src/Soar.AppHost -- --SoarHarness:Fixture=phish-malicious.json --SoarHarness:Playbook=respond-email
dotnet run --project src/Soar.AppHost -- --SoarHarness:Mode=Enforce     # approval cards are logged; post decisions as below
```

Replay more fixtures into the running responder from another shell with `tools/replay`, passing the responder URL shown in the dashboard. Restart the `replay` resource from the dashboard to post the configured fixture again; the responder dedupes by incident and playbook, so a repeat returns "Already in progress or done".

Optional settings come from user secrets as secret parameters, never from a committed file:

```sh
# Also send telemetry to a dev Application Insights.
dotnet user-secrets --project src/Soar.AppHost set Parameters:appinsights-connection-string "<connection string>"
# Real Teams cards from a dev Logic App (trigger URLs carry a SAS signature).
dotnet user-secrets --project src/Soar.AppHost set Parameters:approval-workflow-url "<url>"
dotnet user-secrets --project src/Soar.AppHost set Parameters:post-card-workflow-url "<url>"
```

Key Vault isn't modelled: the responder only reads the two workflow URLs from it, and locally those come from the parameters above.

End-to-end check (boots the AppHost, replays `identity-high.json` and waits for Durable to report the orchestration `Completed`):

```sh
DOCKER_CONTEXT=<your context> dotnet test --project tests/Soar.AppHost.Tests
```

It skips when `func` is missing or older than 4.16. CI doesn't run it (no Docker or Core Tools on the CI runner).

**Production is not deployed by Aspire.** `infra/main.bicep` and its modules are the only deploy path (private endpoints, firewall, AMPLS, Lighthouse, policy and locks). The AppHost throws in publish mode, so `aspire publish` and `aspire deploy` can't produce a competing manifest. The service defaults (OpenTelemetry, health checks) in `src/Soar.ServiceDefaults` switch on only when the AppHost sets `SOAR_ASPIRE_HOSTED=true`, which `infra/` never sets; `ServiceDefaultsTests` checks that nothing is registered without it. Aspire's default HTTP resilience isn't added, because the kit's own `RetryPolicy` (no POST retries on 5xx) must stay the only retry pipeline.

Troubleshooting:

- *AppHost exits with "You must install or update .NET"*: the Aspire CLI found a .NET install without the .NET 10 runtime. Set `DOTNET_ROOT` to the SDK install that `dotnet --info` reports (for example `export DOTNET_ROOT=$HOME/.dotnet`).
- *Orchestration aborts with `TypeLoadException: ...FunctionTimeoutAbortException`*: `func` is older than 4.16. Fix `PATH` as above.
- *"The operation didn't complete within the allowed timeout of 00:02:00" while starting*: Aspire gives its own tools two minutes, which a busy machine can miss. Build first (`dotnet build src/Soar.AppHost`), then try again.
- *"Developer certificates are not trusted"*: the https profile still starts, but the browser warns and `aspire otel` can't read telemetry. Run `dotnet dev-certs https --trust`, or use `--launch-profile http`.
- *`dotnet run` sits at "Trusting certificates..."*: it's waiting for a keychain prompt. Accept it, or start the AppHost non-interactively with `dotnet dnx aspire.cli@17.0.0 -- run --apphost src/Soar.AppHost --non-interactive`.

## Run locally without Aspire

This runs the real Function host, Durable Functions and HTTP triggers, with stand-in API clients that log instead of calling Microsoft (`Soar__Clients__Offline=true`, only honoured when the host environment is Development).

```sh
# 1. Storage emulator (Docker shown; name the context explicitly)
docker --context <your context> run -d --rm --name soar-azurite \
  -p 10000:10000 -p 10001:10001 -p 10002:10002 \
  mcr.microsoft.com/azure-storage/azurite \
  azurite --blobHost 0.0.0.0 --queueHost 0.0.0.0 --tableHost 0.0.0.0 --skipApiVersionCheck --loose

# 2. Settings (local.settings.json is git-ignored)
cp src/Soar.Responder/local.settings.sample.json src/Soar.Responder/local.settings.json

# 3. Host
cd src/Soar.Responder && npx azure-functions-core-tools@4 start --port 7071

# 4. In another shell, post fixtures
dotnet run --project tools/replay -- tests/fixtures/incidents/identity-high.json respond-user
dotnet run --project tools/replay -- tests/fixtures/incidents/phish-malicious.json respond-email
```

Look for `OFFLINE` lines in the host log: each is a call that would have gone to Graph, Defender or Sentinel, including the final incident comment.

To try JSON playbooks, start the host with `Soar__Clients__PlaybooksFolder` set to the full path of `playbooks/`, then replay a fixture to `respond-playbooks`. Edits are picked up on the next replay. The Aspire harness sets this for you.

To exercise approvals, start the host with `Soar__Mode=Enforce`, replay `identity-high.json` to `respond-user`, then post the decision the approval Logic App would send:

```sh
curl -X POST localhost:7071/api/approvals/<instanceId> \
  -H 'content-type: application/json' \
  -d '{"approved":true,"responderUpn":"approver@contoso.com"}'
```

Offline, users whose ID or UPN starts with `approver` are in the approver group and those starting with `protected` are in the protected group. An approval from anyone else is refused and tagged `soar-skipped:not-approver`.

`tools/replay` refuses non-loopback URLs. A deployed responder is private and needs an Entra token.

## Settings reference

All settings are app settings with `__` as the separator. Client values come from `clients/<name>/soar.config.json` at deploy time.

| Setting | Default | Meaning |
|---|---|---|
| `Soar__Mode` | `DryRun` | Kill switch |
| `Soar__TenantId` | none | Client tenant. Callers from other tenants get 403. Required. |
| `Soar__Callers__AllowedAppIds__0..n` | none | Logic App managed identity app IDs. Required. Deployments set index 100 (the Logic App) and 101 (the smoke test), so they add to `callers.allowedAppIds` in the config. |
| `Soar__Callers__AllowedWorkspaceResourceId` | none | Sentinel workspace ARM resource ID. When set (always set by `infra/main.bicep`), incidents from any other workspace are refused with 403. |
| `Soar__Callers__RequiredRole` | `Responder.Invoke` | App role the caller must hold |
| `Soar__Callers__AllowUnauthenticatedLocal` | `false` | Skip the caller check. Development only. |
| `Soar__Actions__<Key>__Enabled` | `true` | Per-action switch, for example `IsolateDevice` |
| `Soar__ProtectedIdentities__GroupId` | none | `SOAR-Protected-Identities`. User actions refuse without it. |
| `Soar__ProtectedIdentities__RoleTemplateIds__n` | 12 privileged roles | Protected directory roles. The account Entra Connect syncs with is always protected too |
| `Soar__ProtectedIdentities__UpnPatterns__n` | none | Globs, for example `breakglass*@*` |
| `Soar__ProtectedDevices__Tags__n` | `soar-no-isolate` | MDE tags |
| `Soar__ProtectedDevices__DeviceGroups__n` | none | MDE device groups |
| `Soar__ProtectedDevices__Devices__n` | none | Machine IDs or host names |
| `Soar__Allowlist__Domains__n`, `IpRanges__n`, `FileHashes__n` | none | Never blocked |
| `Soar__Approvals__ApproverGroupId` | none | `SOAR-Approvers`. Approvals refused without it. |
| `Soar__Approvals__HighSeverityTimeout` / `DefaultTimeout` | 30 min / 4 h | Approval wait |
| `Soar__FanOut__MaxUsers` / `MaxDevices` / `MaxIndicators` | 5 / 10 / 20 | Beyond these, everything needs approval |
| `Soar__Indicators__ExpiryDays` | 30 | Defender indicator expiry |
| `Soar__GitSha` | `unknown` | Stamped on audit rows |
| `Soar__Clients__ManagedIdentityClientId` | none | `id-soar-responder`. Empty means developer sign-in. |
| `Soar__Clients__SentinelWorkspaceId` | none | For `ThreatIntelIndicators` |
| `Soar__Clients__AuditEndpoint`, `AuditRuleId` | none | DCE and DCR for `SoarAudit_CL`. Unset: in memory, with a warning. |
| `Soar__Clients__StateTableEndpoint` | none | Idempotency table. Unset: in memory, with a warning. |
| `Soar__Clients__PlaybookBundleUrl` | none | Blob holding the client's JSON playbooks. Unset: none run, with a warning. |
| `Soar__Clients__PlaybookRefresh` | 1 min | How long before checking for a newer bundle |
| `Soar__Clients__PlaybooksFolder` | none | Development with offline clients only: read playbooks straight from a folder |
| `Soar__Clients__ApprovalWorkflowUrl` | none | Approval workflow trigger URL. Has a SAS signature: use a Key Vault reference. |
| `Soar__Clients__DefenderBaseUrl` | `https://api.security.microsoft.com/api/` | Regional host if the tenant needs one |
| `Soar__Clients__PostCardWorkflowUrl` | none | Post-card workflow trigger URL (notify and report cards, email). SAS: Key Vault reference only. |
| `Soar__QuickWins__<key>` | `true` | Quick-win toggles: phishing, enrichmentComment, severityNotify, deviceMalware, riskySignIn, inboxRules, breakGlassPage, privilegedRoleOutsidePim, riskyOAuthConsent, noiseReduction, weeklyReport |
| `Soar__BusinessHours__TimeZone`, `Start`, `End`, `Days__n` | none | For Medium-severity cards (7.3). Windows or IANA time zone. An unknown zone counts as in hours. |
| `Soar__NoiseReduction__KnownBenign__n__*` | none | `name`, `alertNamePattern` (or its old name, `titlePattern`), `owner`, `addedOn`, `reviewBy`, `dryRunUntil` (7.10) |
| `Soar__NoiseReduction__DuplicateWindow` / `DefaultDryRunPeriod` | 1 day / 14 days | 7.10 |
| `Soar__Phishing__CopySearchWindow`, `MaxCopies`, `ForcePasswordChangeWithoutRiskPolicy`, `CloseClean` | `7 days`, `200`, `false`, `false` | 7.1. The password change is off by default; it needs `User-PasswordProfile.ReadWrite.All`. |
| `Soar__Enrichment__SignInTable`, `SignInLookback`, `RelatedIncidentLookback`, `MaxEntities` | `EntraIdSignInEvents`, `7 days`, `7 days`, `10` | 7.2 |
| `Soar__Enrichment__VpnRanges__n` | none | Full-tunnel VPN ranges: isolation cards warn when the device is on one (6.3) |
| `Soar__Licences__*` | see schema | `EntraIdP2` gates confirm compromised and user risk; `DefenderForOffice365Plan` 2 gates click follow-up; `DefenderForEndpointPlan` 0 skips device actions and enrichment. `DefenderForCloudApps` and `WorkloadIdPremium` are reserved. |
| `Soar__Report__Schedule` | `0 0 22 * * 0` | Weekly report NCRONTAB, **UTC** (Flex Consumption has no `WEBSITE_TIME_ZONE`). Must exist or the host won't start; Bicep always sets it. |
| `Soar__OnCall__EmailTo__n` | none | Also email priority cards, whether or not the Teams post worked (7.7) |
| `Soar__Report__EmailTo__n` | none | Also email the weekly report |
| `Soar__Clients__Offline` | `false` | Stand-in clients. Development only. |

The full list, with types and defaults, is `schemas/soar.config.schema.json`. Values in `soar.config.json` reach the app through `scripts/ConvertTo-AppSettings.ps1`, which keeps the JSON's camelCase (`Soar__quickWins__phishing`); .NET binding is case-insensitive.

## API contracts

### `POST /api/incidents/{playbookType}`

Body: the Sentinel incident trigger payload, unchanged. `playbookType` is one of `respond-user`, `respond-device`, `respond-email`, `respond-ioc`, `respond-inbox-rule`, `respond-oauth-consent`, `notify`, `respond-playbooks` (starts every JSON playbook whose trigger matches) or `respond-undo` (reverses what was done on the incident, after approval).

| Status | When |
|---|---|
| 202 | Started, or already started for this incident and playbook |
| 400 | Not a Sentinel incident payload |
| 401 / 403 | No principal / principal or Sentinel workspace refused |
| 404 | Unknown playbook type |
| 413 | Body over 4 MiB (UTF-8 bytes, including chunked streams without `Content-Length`) |
| 503 | `respond-playbooks` only: the playbooks couldn't be loaded. The Logic App tries again |

### `POST /api/approvals/{instanceId}`

Body: `{"approved": true, "responderUpn": "user@tenant", "comment": "optional", "cardId": "1.1"}` (max 64 KiB UTF-8 bytes, including chunked streams; returns 413 if larger). Returns 202, or 404 when no orchestration with that ID is waiting. The responder re-checks the approver before acting. An answer whose `cardId` isn't the open card's is ignored; one without a `cardId` counts for the open card. `{"notPosted": true, "cardId": "1.1"}` says that Teams didn't take the card: the run stops waiting, and nothing is approved whatever else the body says.

### Approval workflow request

What the responder POSTs to the `approval` Logic App: `instanceId`, `incidentArmId`, `incidentTitle`, `severity`, `playbook`, `steps` (action, target, mode, reason, parameters), `notes`, `timeoutMinutes`, `correlationId`, `cardId` (which card this is: its number and round) and `card` (Adaptive Card 1.4). The card's Approve and Deny buttons submit `{"action":"approve"}` or `{"action":"deny"}`; the comment input's id is `comment`. The workflow posts the card, waits, then builds the callback URL itself from its own `responderBaseUrl` app setting (`{responderBaseUrl}/api/approvals/{instanceId}`) — never from the request body — and POSTs `{"approved", "responderUpn", "comment", "cardId"}` with its managed identity.

### Post-card workflow request

`{"card": object, "priority": bool, "email": {"to": [string], "subject": string, "html": string} | null}`. Used for notify cards, priority cards (7.7, 7.8) and the weekly report.

### Incident labels set by analytics rules

`soar-breakglass` (7.7), `soar-privileged-role` (7.8), `soar-oauth-consent` (7.9) and `soar-audit` (the kit's 3 audit rules about itself, so JSON playbooks skip them). Added by order-1 automation rules keyed on the analytics rule IDs, because analytics rules can't set labels themselves. The `notify` playbook turns the first two into priority cards; they never act on the account.
