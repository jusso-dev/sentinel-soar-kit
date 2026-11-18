#Requires -Version 7.4
<#
.SYNOPSIS
    Checks the Logic App workflow files under infra/workflows/ before they're packaged (DESIGN.md 5.2).
.DESCRIPTION
    Read-only. Exits 1 if any check fails:
      - every .json file parses;
      - every workflow.json has at least one trigger under definition.triggers;
      - every connection referenceName a workflow uses is defined in connections.json;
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

# 2 and 3. Triggers and connection references.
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
