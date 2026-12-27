#Requires -Version 7.4
<#
.SYNOPSIS
    Checks the Logic App workflow files under infra/workflows/ before they're packaged (DESIGN.md 5.2).
.DESCRIPTION
    Read-only. Exits 1 if any check fails:
      - every .json file parses;
      - every workflow.json has at least one trigger under definition.triggers;
      - every connection referenceName a workflow uses is defined in connections.json;
      - every @parameters('...') reference a workflow uses is defined in parameters.json;
      - every Request, Http, ApiConnection and ApiConnectionWebhook trigger or action obfuscates both inputs and outputs
        in run history via runtimeConfiguration.secureData;
      - the trigger workflows (notify and respond-*) are identical except for their own folder name, so a fix
        made to one isn't missed in the others.
.EXAMPLE
    pwsh scripts/Test-Workflows.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..')
)

$ErrorActionPreference = 'Stop'
$workflowsRoot = Join-Path $Root 'infra/workflows'
$failed = 0

function Write-Result {
    param([string] $Path, [string[]] $Problems)
    if ($Problems.Count -eq 0) {
        Write-Host "ok    $Path"
        return
    }
    $script:failed++
    Write-Host "FAIL  $Path"
    $Problems | ForEach-Object { Write-Host "      $_" }
}

# Every value of a "referenceName" key anywhere in a parsed JSON document.
function Get-ReferenceName {
    param($Node)
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            if ($key -eq 'referenceName' -and $Node[$key] -is [string]) { $Node[$key] }
            else { Get-ReferenceName $Node[$key] }
        }
    }
    elseif ($Node -is [System.Collections.IList]) {
        foreach ($item in $Node) { Get-ReferenceName $item }
    }
}

# Every @parameters('...') name referenced anywhere in a parsed JSON document.
function Get-ParameterReference {
    param($Node)
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($val in $Node.Values) { Get-ParameterReference $val }
    }
    elseif ($Node -is [System.Collections.IList]) {
        foreach ($item in $Node) { Get-ParameterReference $item }
    }
    elseif ($Node -is [string]) {
        foreach ($match in [regex]::Matches($Node, "parameters\('([^']+)'\)")) {
            $match.Groups[1].Value
        }
    }
}

# Walks a triggers or actions dictionary (including nested If/else/Scope actions) and yields each named operation.
function Get-WorkflowOperation {
    param([System.Collections.IDictionary] $Operations)
    if (-not $Operations) { return }
    foreach ($name in $Operations.Keys) {
        $op = $Operations[$name]
        if ($op -isnot [System.Collections.IDictionary]) { continue }
        [pscustomobject]@{ Name = $name; Definition = $op }
        if ($op.ContainsKey('actions') -and $op['actions'] -is [System.Collections.IDictionary]) {
            Get-WorkflowOperation $op['actions']
        }
        if ($op.ContainsKey('else') -and $op['else'] -is [System.Collections.IDictionary] -and $op['else'].ContainsKey('actions')) {
            Get-WorkflowOperation $op['else']['actions']
        }
    }
}

function Test-SecureData {
    param([System.Collections.IDictionary] $Operation)
    $props = @($Operation['runtimeConfiguration']?['secureData']?['properties'])
    return ('inputs' -in $props) -and ('outputs' -in $props)
}

if (-not (Test-Path -LiteralPath $workflowsRoot)) {
    Write-Host "FAIL  $workflowsRoot not found"
    exit 1
}

# 1. Every file parses.
$parsed = @{}
foreach ($file in Get-ChildItem -Path $workflowsRoot -Filter '*.json' -Recurse -File) {
    try {
        $parsed[$file.FullName] = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 100
    }
    catch {
        Write-Result $file.FullName @("not valid JSON: $($_.Exception.Message)")
    }
}

# Connection names from every section of connections.json (managedApiConnections, serviceProviderConnections, ...).
$connectionsPath = (Join-Path $workflowsRoot 'connections.json')
$connectionNames = @()
if (Test-Path -LiteralPath $connectionsPath) {
    $connections = $parsed[(Resolve-Path -LiteralPath $connectionsPath).Path]
    if ($connections) {
        foreach ($section in $connections.Values) {
            if ($section -is [System.Collections.IDictionary]) { $connectionNames += $section.Keys }
        }
    }
}

# Parameter names from parameters.json.
$parametersPath = Join-Path $workflowsRoot 'parameters.json'
$parameterNames = @()
if (Test-Path -LiteralPath $parametersPath) {
    $parametersDoc = $parsed[(Resolve-Path -LiteralPath $parametersPath).Path]
    if ($parametersDoc -is [System.Collections.IDictionary]) {
        $parameterNames = @($parametersDoc.Keys)
    }
}

$sensitiveOperationTypes = @('Request', 'Http', 'ApiConnection', 'ApiConnectionWebhook')

# 2, 3, 4 and 5. Triggers, connection references, parameter references, and secureData.
$workflowFiles = @(Get-ChildItem -Path $workflowsRoot -Filter 'workflow.json' -Recurse -File)
foreach ($file in $workflowFiles) {
    $doc = $parsed[$file.FullName]
    if (-not $doc) { continue }
    $problems = @()
    $triggers = $doc['definition']?['triggers']
    if (-not ($triggers -is [System.Collections.IDictionary]) -or $triggers.Count -eq 0) {
        $problems += 'definition.triggers is missing or empty'
    }
    foreach ($ref in @(Get-ReferenceName $doc | Sort-Object -Unique)) {
        if ($ref -notin $connectionNames) { $problems += "connection '$ref' isn't defined in connections.json" }
    }
    foreach ($paramRef in @(Get-ParameterReference $doc | Sort-Object -Unique)) {
        if ($paramRef -notin $parameterNames) { $problems += "parameter '$paramRef' isn't defined in parameters.json" }
    }
    $actions = $doc['definition']?['actions']
    foreach ($op in @(Get-WorkflowOperation $triggers) + @(Get-WorkflowOperation $actions)) {
        $opType = $op.Definition['type']
        if ($opType -in $sensitiveOperationTypes -and -not (Test-SecureData $op.Definition)) {
            $problems += "operation '$($op.Name)' ($opType) must set runtimeConfiguration.secureData.properties to include inputs and outputs"
        }
    }
    Write-Result $file.FullName $problems
}

if ($workflowFiles.Count -eq 0) {
    Write-Result $workflowsRoot @('no workflow.json files found')
}

# 4. Trigger workflows match notify once each one's folder name is replaced.
$notifyPath = Join-Path $workflowsRoot 'notify/workflow.json'
$triggerFiles = @($workflowFiles | Where-Object { $_.Directory.Name -eq 'notify' -or $_.Directory.Name -like 'respond-*' })
if (-not (Test-Path -LiteralPath $notifyPath)) {
    Write-Result $notifyPath @('notify/workflow.json not found; the trigger workflows are compared against it')
}
elseif ($parsed[(Resolve-Path -LiteralPath $notifyPath).Path]) {
    $normalise = {
        param([System.IO.FileInfo] $File)
        $text = (Get-Content -LiteralPath $File.FullName -Raw).Replace($File.Directory.Name, '__PLAYBOOK__')
        $text | ConvertFrom-Json -Depth 100 | ConvertTo-Json -Depth 100 -Compress
    }
    $expected = & $normalise (Get-Item -LiteralPath $notifyPath)
    foreach ($file in $triggerFiles | Where-Object { $_.Directory.Name -ne 'notify' }) {
        if (-not $parsed[$file.FullName]) { continue }
        $problems = @()
        if ((& $normalise $file) -cne $expected) {
            $problems += "differs from notify/workflow.json beyond the playbook name '$($file.Directory.Name)'"
        }
        Write-Result "$($file.FullName) (matches notify)" $problems
    }
}

exit ($failed -gt 0 ? 1 : 0)
