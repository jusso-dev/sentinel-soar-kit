# Starter templates

Copy-ready starting points for extending the kit; each file says where it goes. Nothing in this folder is deployed.
`tests/Soar.Core.Tests` builds and runs the action and enrichment templates, so they keep up with the code. The step-by-step guide, with a worked example, is
[docs/extending.md](../docs/extending.md).

| You want to | Start from | Goes to |
|---|---|---|
| Respond to a new kind of incident (a playbook) | `pwsh scripts/New-SoarPlaybook.ps1 -Name respond-<name> -QuickWin <key>` creates the Logic App workflow from `infra/workflows/notify/workflow.json` and lists every other edit | `infra/workflows/respond-<name>/` |
| Plan the playbook's steps | [playbook/DecisionEngine.Plan.cs.txt](playbook/DecisionEngine.Plan.cs.txt) | `src/Soar.Core/Decisions/DecisionEngine.cs` |
| Route incidents to it in Sentinel | [playbook/automation-rule.bicep.txt](playbook/automation-rule.bicep.txt) | `infra/modules/sentinelAutomationRules.bicep` |
| Test it | [playbook/PlaybookTests.cs](playbook/PlaybookTests.cs), [playbook/fixture.json](playbook/fixture.json) | `tests/Soar.Core.Tests/Playbooks/`, `tests/fixtures/incidents/` |
| Add a response action (a new API call) | [action/ExampleUserAction.cs](action/ExampleUserAction.cs), [action/ExampleUserActionTests.cs](action/ExampleUserActionTests.cs) | `src/Soar.Core/Actions/<Area>/`, `tests/Soar.Core.Tests/Actions/` |
| Look something up before deciding | [enrichment/ExampleSource.cs](enrichment/ExampleSource.cs) | `src/Soar.Core/Enrichment/` |
| Learn the pattern first, with a minimal standalone example | [samples/phishing-starter/](../samples/phishing-starter/DESIGN.md): 1 Function, 1 Logic App, approval email | Deploys on its own (`samples/phishing-starter/infra/main.bicep`) |
| Onboard a new client | `clients/_template/` | `clients/<client>/` ([deployment.md](../docs/deployment.md#2-client-folder)) |
