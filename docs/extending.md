# Extending the kit: templates and new automations

How to add a new automation (a playbook), a new response action or a new enrichment source, and where the starter templates are. Every step below was checked by adding a real example playbook (`respond-mfa-fatigue`) and action to a scratch copy of the repo and running the full build, .NET tests, Pester, PSScriptAnalyzer, `Test-Workflows.ps1`, `Test-ClientConfig.ps1` and the Bicep build until they were green.

**Most new playbooks don't need any of this.** If the actions exist, write a JSON playbook instead: no code, no Bicep, no deployment ([playbooks.md](playbooks.md)). Use this guide to add a new *action* or *enrichment source*, which every JSON playbook can then use, or a built-in playbook with logic JSON can't express.

![Adding a playbook](architecture/img/16-extending.png)

A PDF of this guide is at [extending.pdf](extending.pdf).

**New to Sentinel automation?** Start with the [phishing starter](../samples/phishing-starter/DESIGN.md). It has one Function, one Logic App and an approval email, deploys on its own, and takes about fifteen minutes to read. Come back here to build the same thing properly inside the kit.

## The templates, and where they are

| Template | Where | Use it for |
|---|---|---|
| **Base trigger workflow** | [`infra/workflows/notify/workflow.json`](../infra/workflows/notify/workflow.json) | Every Sentinel-triggered Logic App workflow is a copy of this one with its own name. Don't write a workflow by hand: run `scripts/New-SoarPlaybook.ps1` |
| **Playbook scaffold script** | [`scripts/New-SoarPlaybook.ps1`](../scripts/New-SoarPlaybook.ps1) | Creates `infra/workflows/respond-<name>/workflow.json` from the base workflow and prints every other edit, in order |
| **Starter code** | [`templates/`](../templates/README.md) | Copy-ready plan method, automation rule, action, enrichment source, tests and a fixture. The action and enrichment templates are built and run by the Core tests, so they stay current |
| **Client template** | [`clients/_template/`](../clients/_template) | `soar.config.json` and the two bicepparam files to copy for a new client ([deployment.md](deployment.md#2-client-folder)) |
| **Incident fixtures** | [`tests/fixtures/incidents/`](../tests/fixtures/incidents) | Sanitised Sentinel incident payloads. Copy the nearest one for a new scenario |
| **Phishing starter** | [`samples/phishing-starter/`](../samples/phishing-starter/DESIGN.md) | A standalone, minimal Function + Logic App + approval email to learn the pattern. Not part of the kit's deployment |
| **Helper workflows** | [`infra/workflows/approval/`](../infra/workflows/approval/workflow.json), [`post-card/`](../infra/workflows/post-card/workflow.json) | Shared by every playbook. You don't copy these |

## First decide what you're adding

```text
Is there a Sentinel incident type the kit ignores today?
  yes -> a new PLAYBOOK. Can it be handled with actions the kit already has?
           yes -> a JSON playbook (playbooks.md), or section 1 if JSON can't express the logic
           no  -> playbook + new ACTION (sections 1 and 2)
  no  -> an existing playbook should do more:
           new API call         -> new ACTION, planned from the existing playbook (section 2)
           new lookup only      -> new ENRICHMENT SOURCE (section 3)
           different rules only -> edit that playbook's Plan method in DecisionEngine
```

The 19 existing actions are listed in [architecture.md section 12](architecture.md#12-the-action-pipeline), and the 7 built-in playbooks (plus `respond-playbooks` and `respond-undo`) in [section 13](architecture.md#13-playbook-catalogue). A new playbook that only reuses existing actions needs no new Graph or Defender permissions beyond what those actions already have.

### What you never write

The kit's safety comes from code every automation shares, so a new automation gets it for free. Don't reimplement any of this:

| Already done for you | Where |
|---|---|
| Caller authentication, Sentinel workspace binding, bounded payload limits, parsing, entity validation | `IncidentHttpTrigger`, `IncidentIntake`, `EntityValidator` |
| One orchestration per incident, dedupe, approval cards, timeouts, approver checks, write-back | `IncidentWorkflow`, the `approval` workflow |
| Kill switch, per-action switch, idempotency, guards, DryRun, audit row | `ResponseActionBase` |
| Fan-out caps, `ApprovalOnly` and `DryRun` modes | `DecisionEngine.ApplyFanOutCap`, `ModePolicy` |
| Logic App call to the responder with managed identity, failing unless 202 | The base workflow |

So a playbook is a plan (which actions, on which targets, automatic or approval) plus the routing that gets incidents to it.

## 1. Add a playbook

Worked example: `respond-mfa-fatigue`, gated by a new quick win `mfaFatigue`. It revokes sessions automatically and forces a password change on approval.

### 1.1 Scaffold the workflow

```sh
pwsh scripts/New-SoarPlaybook.ps1 -Name respond-mfa-fatigue -QuickWin mfaFatigue -WhatIf   # preview
pwsh scripts/New-SoarPlaybook.ps1 -Name respond-mfa-fatigue -QuickWin mfaFatigue
```

It writes `infra/workflows/respond-mfa-fatigue/workflow.json`, which is `notify/workflow.json` with the name changed (the route `/api/incidents/respond-mfa-fatigue` and the failure message), and then prints the list below. Omit `-QuickWin` for a playbook that is always on, like `respond-ioc`. Names must start with `respond-`: `Test-Workflows.ps1` only holds `notify` and `respond-*` workflows to the base template.

Never edit the workflow beyond its name. CI fails if a trigger workflow differs from `notify` in anything else, so a fix made to one is never missed in the others. If the base workflow itself needs to change, change `notify` and every `respond-*` copy together.

### 1.2 Register the playbook type and quick win

`src/Soar.Core/Model/ActionNames.cs`:

```csharp
// PlaybookTypes
public const string RespondMfaFatigue = "respond-mfa-fatigue";
// ...and add RespondMfaFatigue to PlaybookTypes.All (the intake returns 404 for unknown types).

// QuickWins
public const string MfaFatigue = "mfaFatigue";
// ...add MfaFatigue to QuickWins.All, and map it in ForPlaybook:
PlaybookTypes.RespondMfaFatigue => MfaFatigue,
```

`ForPlaybook` is what makes the responder plan nothing when the client has the quick win off, independently of the automation rule.

### 1.3 Plan the steps

Copy [`templates/playbook/DecisionEngine.Plan.cs.txt`](../templates/playbook/DecisionEngine.Plan.cs.txt) into `src/Soar.Core/Decisions/DecisionEngine.cs` and route to it from the switch in `Plan()`:

```csharp
PlaybookTypes.RespondMfaFatigue => PlanMfaFatigue(ctx),
```

```csharp
private static List<PlannedStep> PlanMfaFatigue(PlanContext ctx)
{
    var incident = ctx.Incident;
    if (incident.Accounts.Count == 0)
    {
        ctx.Notes.Add("No valid account entities, so no MFA fatigue actions.");
        return [];
    }

    var steps = new List<PlannedStep>();
    foreach (var account in incident.Accounts)
    {
        steps.Add(new(ActionNames.RevokeSessions, TargetKind.User, account.TargetId, ActionMode.Auto, $"MFA fatigue: {incident.Title}"));
        steps.Add(new(ActionNames.ForcePasswordChange, TargetKind.User, account.TargetId, ActionMode.RequiresApproval, "MFA fatigue: password likely known"));
    }

    return steps;
}
```

Rules for a plan method:

- **Plan only.** No API calls. Everything it needs comes from the incident and `incident.Enrichment` (section 3 if you need more).
- **Choose `Auto` only for actions that are cheap to undo and narrow** (revoke sessions, scan, collect evidence, block a hash with a TI match). Disabling accounts, isolating devices, deleting mail or rules, and anything tenant-wide is `RequiresApproval`. The client's mode can only make this stricter: `ApprovalOnly` sends everything to approval and `DryRun` calls nothing.
- **Explain with `ctx.Notes`.** Every reason for not acting goes on the incident comment and the card.
- Targets come from validated entities (`incident.Accounts`, `Hosts`, `Indicators`, `MailMessages`), never from free text.

### 1.4 Route incidents to it in Sentinel

Copy [`templates/playbook/automation-rule.bicep.txt`](../templates/playbook/automation-rule.bicep.txt) into the `respondRules` array in `infra/modules/sentinelAutomationRules.bicep`. Each rule there deploys twice: once for new incidents, and once for incidents that gain an alert. List it in that file's header comment too:

```bicep
{
  name: 'respond-mfa-fatigue'
  displayName: 'Respond: MFA fatigue'
  order: 56
  enabled: qw(quickWins, 'mfaFatigue')
  conditions: [
    prop('AlertProductNames', 'Contains', products.idp)
  ]
  actions: [ playbook(logicAppId, tenant().tenantId, 'respond-mfa-fatigue') ]
}
```

- Use the next free order: 50 to 55 are taken, so 56 and up. Lower orders run first and later rules see their labels.
- Keep conditions loose and let the code decide. `AlertProductNames` takes `Contains` only (the API rejects `Equals`).
- **Never use `IncidentTitle`.** The Defender portal names incidents itself and renames them. The condition for an alert's name is only in preview API versions, so say which alerts the playbook is for in code, in `Scopes` in `src/Soar.Core/Workflow/AlertRouting.cs`:

  ```csharp
  ["respond-mfa-fatigue"] = [new([EntraIdProtection], ["mfa fatigue", "mfa spamming"])],
  ```

  A run then gets only the accounts, devices and files on those alerts. Without an entry it's about every alert on the incident.
- A switched-off quick win deploys the rule disabled, not absent, so the kill switch and re-enabling are one property.
- The rule has to deploy after the workflow exists. The pipeline already handles that (pass 1 without rules, zip deploy, pass 2), so nothing extra is needed.

If the incident only exists because of a detection you also want to ship, add a scheduled analytics rule to `infra/modules/sentinelAnalyticsRules.bicep` and have it set a label in an order 1 label rule, like `soar-oauth-consent`.

### 1.5 Config, schema and permissions (only with a quick win)

| File | Change | Why |
|---|---|---|
| `schemas/soar.config.schema.json` | `quickWins.properties`: `"mfaFatigue": { "type": "boolean" }` | `additionalProperties` is false, so a client config with the key fails validation until it's here. `ClientConfigTests` checks the schema keys match `QuickWins.All` |
| `clients/_template/soar.config.json` | `"mfaFatigue": true` | `ClientConfigTests` requires every quick win in the template, all `true` |
| Every existing `clients/<client>/soar.config.json` | `"mfaFatigue": false` until the client opts in | A **missing** key means on, so leaving it out would switch the playbook on for that client at the next deployment |
| `scripts/SoarPermissionMap.psd1` | `mfaFatigue = @{ Graph = @('User.RevokeSessions.All', 'User-PasswordProfile.ReadWrite.All') }`, or `@{}` if every action it uses is already granted | `Get-PermissionMap.ps1` warns about an unknown quick win and grants it nothing; `Test-AppRoles.ps1` checks drift against this |
| `scripts/tests/TestHelpers.ps1` | Add `'mfaFatigue'` to `$all` in `New-TestConfig` | So Pester configs list it |

After merging, a client admin re-runs `Grant-AppRoles.ps1` through PIM for each client that turns it on (see [deployment.md section 5](deployment.md#5-grant-api-permissions-client-admin-through-pim)). The pipeline never grants permissions.

### 1.6 Tests and fixture

1. Copy [`templates/playbook/fixture.json`](../templates/playbook/fixture.json) (or the nearest existing fixture) to `tests/fixtures/incidents/mfa-fatigue.json`. Give it a new `eventUniqueId` and incident ID, an alert with a name and product your `Scopes` entry matches, and the entities your plan needs. Keep it sanitised: `contoso.com` users, RFC 5737 IPs, `.example` domains.
2. Copy [`templates/playbook/PlaybookTests.cs`](../templates/playbook/PlaybookTests.cs) to `tests/Soar.Core.Tests/Playbooks/MfaFatigueTests.cs` and assert your plan.
3. Add an `InlineData` row for the new quick win to `QuickWinToggleTests` in `tests/Soar.Core.Tests/Playbooks/QuickWinDecisionTests.cs`.
4. Update `Plan_snapshot_across_all_fixtures` in `tests/Soar.Core.Tests/Decisions/DecisionEngineTests.cs`. Every fixture's row gains a `respond-mfa-fatigue=…` entry and there is a row for your new fixture. The test is meant to fail until you update it deliberately: read the diff, check each count is what you intended, then paste in the rows it prints.

### 1.7 Documentation

List the new playbook type in `tools/replay/ReplayApp.cs` (usage), [development.md](development.md#api-contracts) (API contract), [architecture.md section 13](architecture.md#13-playbook-catalogue) and the diagram row in `docs/architecture/render.py`, and the README's flow description. Then regenerate the diagrams and PDFs (see the top of [architecture.md](architecture.md)).

### 1.8 Check locally

```sh
dotnet build SentinelSoarKit.slnx -c Release -warnaserror
dotnet test --project tests/Soar.Core.Tests -c Release
dotnet test --project tests/Soar.Clients.Tests -c Release
dotnet test --project tests/Soar.Responder.Tests -c Release
dotnet test --project tests/Soar.Cli.Tests -c Release
dotnet test --project samples/phishing-starter/tests -c Release
dotnet run --project tools/soar -- check
dotnet run --project tools/soar -- catalog --check
pwsh scripts/Test-Workflows.ps1
pwsh scripts/Test-ClientConfig.ps1
pwsh -c 'Invoke-Pester scripts/tests'
pwsh -c 'Invoke-ScriptAnalyzer -Path scripts -Recurse'
az bicep build --file infra/main.bicep --stdout > /dev/null
az bicep build-params --file clients/_template/params.prod.bicepparam --stdout > /dev/null
```

Then replay the fixture through the real responder and Durable orchestration with the Aspire harness ([development.md](development.md#run-with-aspire)). No tenant is touched; every client is an offline stub:

```sh
DOCKER_CONTEXT=<your context> dotnet run --project src/Soar.AppHost -- \
  --SoarHarness:Fixture=mfa-fatigue.json --SoarHarness:Playbook=respond-mfa-fatigue
```

### 1.9 Roll out

1. Merge, cut a release, deploy each client with the quick win still `false`.
2. For a pilot client: set it `true`, have the client admin run `Grant-AppRoles.ps1`, redeploy. The client's `mode` decides how it behaves; a new client is in `DryRun`, so the first incidents only produce "would have done" comments, cards and audit rows.
3. Review `SoarAudit_CL` for the playbook (`| where Playbook == "respond-mfa-fatigue"`) before moving the client to `ApprovalOnly`, then `Enforce`.

In the dev tenant, add a route for the new tag to `playbookRoutes` in `infra/dev/testIncidents.bicep` and a scenario to `scripts/dev/Send-SoarTestIncident.ps1` ([dev-testing.md](dev-testing.md)).

## 2. Add a response action

Use this when no existing action makes the API call you need.

1. **Name.** Add a constant to `ActionNames` and to `ActionNames.All`, for example `public const string ExampleUserAction = "example-user-action";`. The name is used in plans, audit rows and the per-action switch `Soar__Actions__ExampleUserAction__Enabled`.
2. **Class.** Copy [`templates/action/ExampleUserAction.cs`](../templates/action/ExampleUserAction.cs) to `src/Soar.Core/Actions/<Area>/`. Derive from `UserActionBase` (protected identity guard) or `DeviceActionBase` (protected device guard), or from `ResponseActionBase` with your own `CheckGuardsAsync`. Set `DefaultMode`, implement `ExecuteCoreAsync` with the one API call, and `RollbackCoreAsync` with `CanUndo => true` if the API can undo it. Don't add a mode check, an idempotency check or an audit write: the base class runs all of them around your method. An answer can get lost after Microsoft did what you asked. If that can be seen afterwards, override `FindOwnWorkAsync` with `CanFindOwnWork => true` (and `FindRollbackAsync` for undo), so the kit reports it as done and not as failed. If somebody else could have done it before, look for that in `LookFirstAsync`, or undo would reverse their work: `DisableUserAction` has all of them.
3. **Client.** If the call isn't on an existing interface in `src/Soar.Core/Abstractions/Clients.cs`, add a method there and implement it in `src/Soar.Clients` (Graph, Defender or Sentinel), plus the fakes in `tests/Soar.Testing/Fakes.cs` and the offline stub in `src/Soar.Responder/Local/OfflineClients.cs`. Derive from `JsonApiClient` and use its helpers (`GetOrNullAsync`, `SendJsonAsync`, `SendForJsonAsync`) so it gets the token handler and the retry policy (POSTs are never retried on 5xx).
4. **Register.** `services.AddTransient<IResponseAction, YourAction>()` in `src/Soar.Core/ServiceCollectionExtensions.cs`, and the same instance in the `ActionCatalog` list in `tests/Soar.Testing/Kit.cs`.
5. **Schema.** Add the PascalCase key to the `actions` `patternProperties` regex in `schemas/soar.config.schema.json`. `Schema_action_keys_match_the_code` fails until you do.
6. **Offer it to JSON playbooks.** Add it to `PlaybookActions.All` in `src/Soar.Core/Playbooks/PlaybookActions.cs`, with its targets and settings, and teach `PlaybookPlanner.Targets` any new kind of target. `PlaybookVocabularyTests` fails until every action is listed and agrees with its class about approval and undo. Then run `dotnet run --project tools/soar -- catalog` to update the JSON schema, the builder page and the permission scripts, and add a row to the table in `playbooks.md`.
7. **Permissions.** In `scripts/SoarPermissionMap.psd1`, add the app role under `Actions` (for JSON playbooks) and to the right quick win, with a comment naming the API call. Check the role name against the Microsoft Learn API reference; prefer the least-privileged role that allows the call. If no quick win fits, discuss it before adding to `Always`.
8. **Plan it** from a playbook's Plan method (section 1.3).
9. **Tests.** Copy [`templates/action/ExampleUserActionTests.cs`](../templates/action/ExampleUserActionTests.cs): it succeeds with an approver, refuses a protected target and calls nothing in DryRun. Add a rollback test if you implemented rollback, and client tests in `tests/Soar.Clients.Tests` for the HTTP call.

**Runs that are waiting for an approval when you deploy** are played back by Durable through the new code. In `IncidentWorkflow`, a new call may only come after everything that was there before, or depend on something only new runs have. `OpenRunTests` plays recorded runs back and fails when that's broken. Fix the code then, not the recording.

Anything that crosses a Durable boundary must round-trip through System.Text.Json, and enums need `[JsonConverter(typeof(JsonStringEnumConverter<T>))]`; `SerializationContractTests` covers this.

## 3. Add an enrichment source

Use this when a plan needs data the incident doesn't carry (a Graph lookup, a KQL query).

1. Copy [`templates/enrichment/ExampleSource.cs`](../templates/enrichment/ExampleSource.cs) to `src/Soar.Core/Enrichment/`.
2. `AppliesTo` limits it to the playbooks (and quick win) that need it, so other playbooks don't pay for the call. `Order` decides when it runs (lower first; existing sources use 1 to 70).
3. Put what you find on `IncidentEnrichment` in `src/Soar.Core/Model/Enrichment.cs` (add a property if `Notes` isn't enough), so the plan, the card (`SoarCards`) and the comment (`IncidentCommentBuilder`) can use it.
4. Register it with `services.AddTransient<IEnrichmentSource, YourSource>()` in `src/Soar.Core/ServiceCollectionExtensions.cs` and in the enrichment source list in `tests/Soar.Testing/Kit.cs`.
5. Sources fail soft: an exception becomes a note and the playbook continues. Plan for missing data, and say so in a note rather than acting on a guess.
6. To let JSON playbooks use what it finds, override `CanRun`, add the source to `SourceNames` and its facts to `PlaybookFacts.All`, list its permissions under `Sources` in `SoarPermissionMap.psd1`, and run `soar catalog`. Add each fact to the table in `playbooks.md`, and its value to `Every_fact_reads_the_right_value` in `PlaybookVocabularyTests`. A fact the source couldn't supply must read as unknown, never as empty or false.
7. KQL goes in `src/Soar.Core/Queries` and must use the escaping helpers in `Kql`; never concatenate entity values into a query.

## Checklist

| | Playbook | Action | Enrichment |
|---|---|---|---|
| `scripts/New-SoarPlaybook.ps1` (workflow) | yes | | |
| `ActionNames.cs` (`PlaybookTypes`, `QuickWins`, `ActionNames`) | yes | yes | |
| `DecisionEngine.cs` | yes | plan it | use it |
| `sentinelAutomationRules.bicep` | yes | | |
| Schema, client configs, `SoarPermissionMap.psd1`, `TestHelpers.ps1` | with a quick win | schema, permission map | |
| `ServiceCollectionExtensions.cs`, `Kit.cs` | | yes | yes |
| Fixture, tests, decision snapshot | yes | yes | yes |
| Docs and diagrams | yes | architecture.md section 12 | |
