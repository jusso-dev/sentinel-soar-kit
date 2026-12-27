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
        in at once. clients/_template is exempt (it is the placeholder file);
      - an address range the responder can't read. It would skip the entry, so an address meant to be on the allowlist
        could be blocked.
    Also checks clients/*/release.json against schemas/release.schema.json, and that a client with two environments says
    which one handles incidents.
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
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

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

function Test-AddressRange {
    # As Soar.Core's IpRange reads it: a whole address, and a prefix that fits it.
    param([string] $Value)

    $address, $bits = $Value -split '/', 2
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip)) { return $false }
    $v4 = $ip.AddressFamily -eq 'InterNetwork'
    if ($v4 -and $address -notmatch '^((0|[1-9]\d{0,2})\.){3}(0|[1-9]\d{0,2})$') { return $false }
    return $null -eq $bits -or ($bits -match '^\d{1,3}$' -and [int]$bits -le ($v4 ? 32 : 128))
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
    $problems = @(Get-SoarSchemaProblem -Json $json -SchemaPath $schema)
    $valid = $problems.Count -eq 0

    # Here rather than in the schema, which can only say it in a way that shows up next to every other mistake.
    if ($valid) {
        foreach ($rule in @((($json | ConvertFrom-Json -AsHashtable)['noiseReduction'] ?? @{})['knownBenign'] | Where-Object { $_ })) {
            $patterns = @('alertNamePattern', 'titlePattern' | Where-Object { $rule.Contains($_) })
            if ($patterns.Count -ne 1) {
                $valid = $false
                $problems += "known-benign rule '$($rule['name'])' " + ($patterns.Count -eq 0 ? "needs an alertNamePattern: the name of the alert it's about" : 'has both alertNamePattern and titlePattern. Remove titlePattern, the old name')
            }
        }
    }

    if ($valid) {
        $config = $json | ConvertFrom-Json -AsHashtable
        foreach ($list in @('allowlist', 'ipRanges'), @('enrichment', 'vpnRanges')) {
            foreach ($range in @(($config[$list[0]] ?? @{})[$list[1]] | Where-Object { $_ -and -not (Test-AddressRange $_) })) {
                $valid = $false
                $problems += "$($list -join '.'): '$range' isn't an address or range, so it would be ignored. Write it like 203.0.113.10 or 10.8.0.0/16"
            }
        }
    }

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

# Which release each client runs (docs/gitops.md). Optional: a client without the file is deployed by hand.
$releaseSchema = Join-Path $Root 'schemas/release.schema.json'
foreach ($file in @(Get-ChildItem -Path $searchRoot -Filter 'release.json' -Recurse)) {
    $json = Get-Content -Path $file.FullName -Raw
    $problems = @(Get-SoarSchemaProblem -Json $json -SchemaPath $releaseSchema)
    if ($problems.Count -eq 0) {
        $environments = ($json | ConvertFrom-Json -AsHashtable).environments
        foreach ($name in $environments.Keys) {
            $follows = $environments[$name]['follows']
            if ($follows -and ($follows -eq $name -or -not $environments.Contains($follows))) {
                $problems += "$name follows '$follows', which isn't another environment in this file"
            }
            elseif ($follows) {
                $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $null = $seen.Add($name)
                $cursor = $follows
                while ($cursor -and $environments.Contains($cursor)) {
                    if (-not $seen.Add($cursor)) {
                        $problems += "$name is part of a follows cycle through '$cursor'"
                        break
                    }
                    $cursor = $environments[$cursor]['follows']
                }
            }
            if ($environments[$name]['version'] -and -not (Test-Path -LiteralPath (Join-Path $file.Directory.FullName "params.$name.bicepparam"))) {
                $problems += "$name has a version but there's no params.$name.bicepparam"
            }
        }

        # Two environments of one client share its Sentinel workspace.
        $deployed = @($environments.Keys | Where-Object { $environments[$_]['version'] })
        $configPath = Join-Path $file.Directory.FullName 'soar.config.json'
        if ($deployed.Count -gt 0 -and (Test-Path -LiteralPath $configPath)) {
            $config = Read-SoarJson -Path $configPath
            $owner = ($config['deployment'] ?? @{})['incidentsHandledBy']
            if ($deployed.Count -gt 1 -and -not $owner) {
                $problems += "$($deployed -join ' and ') both have a version, and read the same Sentinel workspace. Say which one gets the incidents: deployment.incidentsHandledBy in soar.config.json"
            }
            if ($owner -and $owner -notin $deployed) {
                $problems += "deployment.incidentsHandledBy is $owner, which has no version here, so nothing would handle incidents"
            }
            if ($deployed.Count -gt 1 -and ($config['network'] ?? @{})['centralPrivateDnsResourceGroupId']) {
                $problems += "$($deployed -join ' and ') can't both use the central private DNS zones: Azure Monitor private link allows one scope for each set of zones"
            }
        }
    }
    if ($problems.Count -eq 0) { Write-Host "ok    $($file.FullName)"; continue }
    $failed++
    Write-Host "FAIL  $($file.FullName)"
    $problems | ForEach-Object { Write-Host "      $_" }
}

if ($files.Count -eq 0) {
    Write-Host 'No client configs found.'
}

exit ($failed -gt 0 ? 1 : 0)
