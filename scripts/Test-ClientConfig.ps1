#Requires -Version 7.4
<#
.SYNOPSIS
    Validates every clients/*/soar.config.json against schemas/soar.config.schema.json (DESIGN.md 12).
.DESCRIPTION
    Read-only. Exits 1 if any file fails, so CI fails on a typo in a protected-group ID rather than the guard
    failing closed in production. Also refuses a client folder whose name doesn't match its "client" value
    (except _template).
.EXAMPLE
    pwsh scripts/Test-ClientConfig.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..')
)

$ErrorActionPreference = 'Stop'
$schema = Join-Path $Root 'schemas/soar.config.schema.json'
$files = Get-ChildItem -Path (Join-Path $Root 'clients') -Filter 'soar.config.json' -Recurse
$failed = 0

foreach ($file in $files) {
    $folder = $file.Directory.Name
    $json = Get-Content -Path $file.FullName -Raw
    $errors = $null
    $valid = Test-Json -Json $json -SchemaFile $schema -ErrorVariable errors -ErrorAction SilentlyContinue

    if ($valid -and $folder -ne '_template') {
        $client = ($json | ConvertFrom-Json).client
        if ($client -ne $folder) {
            $valid = $false
            $errors = @("client '$client' does not match folder '$folder'")
        }
    }

    if ($valid) {
        Write-Host "ok    $($file.FullName)"
    }
    else {
        $failed++
        Write-Host "FAIL  $($file.FullName)"
        $errors | ForEach-Object { Write-Host "      $_" }
    }
}

if ($files.Count -eq 0) {
    Write-Host 'No client configs found.'
}

exit ($failed -gt 0 ? 1 : 0)
