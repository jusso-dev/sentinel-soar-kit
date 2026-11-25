#Requires -Version 7.4
<#
.SYNOPSIS
    Validates every clients/*/soar.config.json against schemas/soar.config.schema.json (DESIGN.md 12).
.DESCRIPTION
    Read-only. Exits 1 if any file fails, so CI fails on a typo in a protected-group ID rather than the guard
    failing closed in production. Also refuses:
      - a client folder whose name doesn't match its "client" value;
      - a template value left in a client config: the all-zero GUID, the word REPLACE, or a contoso or
        example.com address. Each one is listed by its JSON path, so a new client sees everything left to fill
        in at once. clients/_template is exempt (it is the placeholder file).
.PARAMETER Root
    Repo root. Defaults to the parent of this script's folder.
.PARAMETER Client
    Check one client folder only.
.EXAMPLE
    pwsh scripts/Test-ClientConfig.ps1
.EXAMPLE
    pwsh scripts/Test-ClientConfig.ps1 -Client acme     # what's still to fill in for a new client
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),

    [ValidatePattern('^[a-z0-9_][a-z0-9-]{1,30}$')]
    [string] $Client
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Values that only ever come from clients/_template. A real client config holding one is unfinished.
$placeholderPatterns = [ordered]@{
    'the all-zero GUID'          = '00000000-0000-0000-0000-000000000000'
    'a REPLACE marker'           = '(?i)replace'
    'a contoso address'          = '(?i)contoso'
    'an example.com placeholder' = '(?i)(^|[@.])example\.com$'
}

function Find-Placeholder {
    # Walks the parsed JSON and returns "path: value (kind)" for every string that is still a template value.
    param([object] $Node, [string] $Path)

    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            if ($key -eq '$schema') { continue }
            Find-Placeholder -Node $Node[$key] -Path ($Path ? "$Path.$key" : $key)
        }
        return
    }
    if ($Node -is [System.Collections.IList] -and $Node -isnot [string]) {
        for ($i = 0; $i -lt $Node.Count; $i++) {
            Find-Placeholder -Node $Node[$i] -Path "$Path[$i]"
        }
        return
    }
    if ($Node -is [string]) {
        foreach ($kind in $placeholderPatterns.Keys) {
            if ($Node -match $placeholderPatterns[$kind]) {
                "$Path = '$Node' ($kind)"
                return
            }
        }
    }
}

$schema = Join-Path $Root 'schemas/soar.config.schema.json'
$clientsDir = Join-Path $Root 'clients'
$searchRoot = $Client ? (Join-Path $clientsDir $Client) : $clientsDir
if ($Client -and -not (Test-Path -LiteralPath (Join-Path $searchRoot 'soar.config.json'))) {
    Write-Host "No clients/$Client/soar.config.json. Start with: cp -r clients/_template clients/$Client"
    exit 1
}
$files = @(Get-ChildItem -Path $searchRoot -Filter 'soar.config.json' -Recurse)
$failed = 0

foreach ($file in $files) {
    $folder = $file.Directory.Name
    $json = Get-Content -Path $file.FullName -Raw
    $errors = $null
    $valid = Test-Json -Json $json -SchemaFile $schema -ErrorVariable errors -ErrorAction SilentlyContinue
    $problems = @($errors | ForEach-Object { "$_" })

    if ($valid -and $folder -ne '_template') {
        $config = $json | ConvertFrom-Json -AsHashtable
        if ($config.client -ne $folder) {
            $valid = $false
            $problems += "client '$($config.client)' does not match folder '$folder'"
        }
        $left = @(Find-Placeholder -Node $config -Path '')
        if ($left.Count -gt 0) {
            $valid = $false
            $problems += "$($left.Count) template value(s) still to fill in:"
            $problems += $left | ForEach-Object { "  $_" }
        }
    }

    if ($valid) {
        Write-Host "ok    $($file.FullName)"
    }
    else {
        $failed++
        Write-Host "FAIL  $($file.FullName)"
        $problems | ForEach-Object { Write-Host "      $_" }
    }
}

if ($files.Count -eq 0) {
    Write-Host 'No client configs found.'
}

exit ($failed -gt 0 ? 1 : 0)
