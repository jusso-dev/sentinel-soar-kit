#Requires -Version 7.4
<#
.SYNOPSIS
    Scaffolds a new response playbook: the thin Logic App workflow, then prints every other edit to make.
.DESCRIPTION
    Copies infra/workflows/notify/workflow.json, the base template every trigger workflow is made from, to
    infra/workflows/<Name>/workflow.json with the playbook name substituted. That is the only file it writes;
    Test-Workflows.ps1 (CI) fails if a trigger workflow drifts from notify in anything but its name.

    The playbook's logic lives in the responder, so the script then lists the code, Bicep, config and test edits
    to make, in order, with the file for each. docs/extending.md walks through them with a worked example.

    Nothing is deployed and no tenant is contacted.
.PARAMETER Name
    Playbook type, lower case, starting with respond- (for example respond-mfa-fatigue). It becomes the workflow
    folder, the responder route /api/incidents/<Name> and the PlaybookTypes constant value.
.PARAMETER QuickWin
    Optional camelCase quick-win key that switches the playbook on and off per client (for example mfaFatigue).
    Omit it for a playbook that is always on, like respond-ioc.
.PARAMETER Root
    Repository root. Defaults to the parent of this script's folder.
.EXAMPLE
    pwsh scripts/New-SoarPlaybook.ps1 -Name respond-mfa-fatigue -QuickWin mfaFatigue
.EXAMPLE
    pwsh scripts/New-SoarPlaybook.ps1 -Name respond-mfa-fatigue -WhatIf
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^respond-[a-z0-9]+(-[a-z0-9]+)*$')]
    [string] $Name,

    [ValidatePattern('^[a-z][a-zA-Z0-9]*$')]
    [string] $QuickWin,

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workflows = Join-Path $Root 'infra/workflows'
$template = Join-Path $workflows 'notify/workflow.json'
$target = Join-Path $workflows "$Name/workflow.json"

if (-not (Test-Path -LiteralPath $template)) { throw "Base template $template not found." }
if (Test-Path -LiteralPath (Split-Path -Parent $target)) { throw "infra/workflows/$Name already exists." }

# notify appears only as the playbook name in the route and the failure message; Test-Workflows.ps1 checks the
# copy is identical to notify apart from that.
$content = (Get-Content -LiteralPath $template -Raw).Replace('notify', $Name)

if ($PSCmdlet.ShouldProcess("infra/workflows/$Name/workflow.json", 'Create from infra/workflows/notify/workflow.json')) {
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target)
    Set-Content -LiteralPath $target -Value $content -NoNewline
    Write-Host "Created infra/workflows/$Name/workflow.json"
}

$parts = ($Name -replace '^respond-', '').Split('-') | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) }
$const = 'Respond' + ($parts -join '')
$gate = if ($QuickWin) { "qw(quickWins, '$QuickWin')" } else { 'true' }

$steps = [System.Collections.Generic.List[string]]::new()
$steps.Add("src/Soar.Core/Model/ActionNames.cs       PlaybookTypes: const $const = `"$Name`", and add it to All.")
if ($QuickWin) {
    $steps.Add("src/Soar.Core/Model/ActionNames.cs       QuickWins: const for `"$QuickWin`", add to All, and map $const in ForPlaybook.")
}
$steps.Add('src/Soar.Core/Decisions/DecisionEngine.cs  Plan(): route PlaybookTypes.' + $const + ' to a new Plan method (templates/playbook/DecisionEngine.Plan.cs.txt).')
$steps.Add('src/Soar.Core/Enrichment/                  Optional: an IEnrichmentSource whose AppliesTo checks the playbook; register it in Soar.Core ServiceCollectionExtensions.')
$steps.Add("infra/modules/sentinelAutomationRules.bicep  respondRules (templates/playbook/automation-rule.bicep.txt): name '$Name', next free order (56+), enabled: $gate.")
$steps.Add("src/Soar.Core/Workflow/AlertRouting.cs    Scopes: the products and alert names $Name is for. Without an entry each run is about every alert on the incident.")
if ($QuickWin) {
    $steps.Add("schemas/soar.config.schema.json           quickWins.properties: `"$QuickWin`": { `"type`": `"boolean`" }.")
    $steps.Add("clients/_template/soar.config.json        quickWins: `"$QuickWin`": true (ClientConfigTests requires every key, all true).")
    $steps.Add("clients/<every existing client>/soar.config.json  quickWins: `"$QuickWin`" explicitly, false until the client opts in. A missing key means on for Bicep and the code, but Grant-AppRoles.ps1 grants nothing for it.")
    $steps.Add("scripts/SoarPermissionMap.psd1            QuickWins: $QuickWin = @{ Graph = @(...) } with the API roles its actions need (@{} if none).")
    $steps.Add("scripts/tests/TestHelpers.ps1             New-TestConfig: add '$QuickWin' to `$all.")
}
$steps.Add('tests/fixtures/incidents/<scenario>.json    A sanitised Sentinel incident that should trigger it.')
$steps.Add('tests/Soar.Core.Tests/Decisions/DecisionEngineTests.cs  Update Plan_snapshot_across_all_fixtures on purpose (every row gains the new playbook).')
$steps.Add('tests/Soar.Core.Tests/Playbooks/            Plan tests from templates/playbook/PlaybookTests.cs; QuickWinToggleTests InlineData if it has a quick win.')
$steps.Add('tools/replay/Program.cs, docs/development.md (API contracts), docs/architecture.md section 13, README.md  List the new playbook type.')
$steps.Add('Check: dotnet build -c Release; dotnet test; pwsh scripts/Test-Workflows.ps1; Invoke-Pester scripts/tests; az bicep build --file infra/main.bicep.')

Write-Host ''
Write-Host "Next, for $Name (docs/extending.md has the details):"
$i = 1
foreach ($s in $steps) {
    Write-Host ("  {0,2}. {1}" -f $i, $s)
    $i++
}
