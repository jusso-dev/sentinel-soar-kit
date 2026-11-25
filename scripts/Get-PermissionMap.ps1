#Requires -Version 7.4
<#
.SYNOPSIS
    Returns the API app roles the kit needs, either the whole map or what one client's config requires.
.DESCRIPTION
    Reads SoarPermissionMap.psd1, the single source of truth for Graph and WindowsDefenderATP app roles
    (DESIGN.md 8). Grant-AppRoles.ps1 and Test-AppRoles.ps1 both call this script, so a role is only ever added in
    one place.

    Without -ConfigPath it returns the raw map. With -ConfigPath it returns one object per required role for
    id-soar-responder, with the quick wins that need it:

        Resource  Graph | WindowsDefenderATP
        AppId     resource application ID
        Value     app role value, for example User.RevokeSessions.All
        Reasons   always, quickWins.phishing, ...

    Quick-win toggles can be booleans ("phishing": true) or objects with an "enabled" property, so the C# side can
    grow per-quick-win settings without breaking this script. An enabled quick win that the map doesn't know is
    reported with a warning and grants nothing.

    Read-only. Makes no network calls.
.PARAMETER ConfigPath
    Path to clients/<name>/soar.config.json.
.PARAMETER AsJson
    Emit JSON instead of objects.
.EXAMPLE
    pwsh scripts/Get-PermissionMap.ps1 -ConfigPath clients/<client>/soar.config.json | Format-Table
.EXAMPLE
    pwsh scripts/Get-PermissionMap.ps1 -AsJson
#>
[CmdletBinding()]
param(
    [string] $ConfigPath,
    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$map = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'SoarPermissionMap.psd1')

function Get-ConfigValue {
    param([System.Collections.IDictionary] $Config, [string] $Path)

    $node = $Config
    foreach ($segment in $Path.Split('.')) {
        if ($node -isnot [System.Collections.IDictionary] -or -not $node.Contains($segment)) {
            return [pscustomobject]@{ Found = $false; Value = $null }
        }
        $node = $node[$segment]
    }
    return [pscustomobject]@{ Found = $true; Value = $node }
}

function Test-QuickWinEnabled {
    param([object] $Toggle)

    if ($Toggle -is [bool]) { return $Toggle }
    if ($Toggle -is [System.Collections.IDictionary] -and $Toggle.Contains('enabled')) { return [bool]$Toggle['enabled'] }
    return $false
}

if (-not $ConfigPath) {
    if ($AsJson) { return $map | ConvertTo-Json -Depth 10 }
    return $map
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Config not found: $ConfigPath"
}
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -AsHashtable

# Value -> reasons, per resource. Ordered so output is stable.
$required = [ordered]@{}
function Add-Requirement {
    param([string] $Resource, [string[]] $Values, [string] $Reason)

    foreach ($value in $Values) {
        $key = "$Resource|$value"
        if (-not $required.Contains($key)) {
            $required[$key] = [pscustomobject]@{
                Resource = $Resource
                AppId    = $map.Resources[$Resource].AppId
                Value    = $value
                Reasons  = [System.Collections.Generic.List[string]]::new()
            }
        }
        if ($Reason -notin $required[$key].Reasons) { $required[$key].Reasons.Add($Reason) }
    }
}

foreach ($resource in $map.Always.Keys | Sort-Object) {
    Add-Requirement -Resource $resource -Values $map.Always[$resource] -Reason 'always'
}

$quickWins = if ($config.Contains('quickWins') -and $config['quickWins'] -is [System.Collections.IDictionary]) { $config['quickWins'] } else { @{} }
$enabled = @($quickWins.Keys | Where-Object { Test-QuickWinEnabled $quickWins[$_] } | Sort-Object)

foreach ($name in $enabled) {
    if (-not $map.QuickWins.ContainsKey($name)) {
        Write-Warning "quickWins.$name is enabled but Get-PermissionMap doesn't know it; no API roles requested for it. Add it to SoarPermissionMap.psd1."
        continue
    }
    $entry = $map.QuickWins[$name]
    foreach ($resource in $entry.Keys | Sort-Object) {
        Add-Requirement -Resource $resource -Values $entry[$resource] -Reason "quickWins.$name"
    }
}

foreach ($conditional in $map.Conditional) {
    if ($conditional.QuickWin -notin $enabled) { continue }
    foreach ($path in $conditional.Settings) {
        $setting = Get-ConfigValue -Config $config -Path $path
        if (-not $setting.Found) { continue }
        if ($setting.Value -eq $true) {
            foreach ($resource in $conditional.Keys | Where-Object { $map.Resources.ContainsKey($_) } | Sort-Object) {
                Add-Requirement -Resource $resource -Values $conditional[$resource] -Reason $path
            }
        }
        break
    }
}

# Drop a narrower role when a broader one that covers it is already required.
foreach ($key in @($required.Keys)) {
    $item = $required[$key]
    $broader = $map.Supersedes[$item.Value]
    if ($broader -and $required.Contains("$($item.Resource)|$broader")) {
        foreach ($reason in $item.Reasons) {
            if ($reason -notin $required["$($item.Resource)|$broader"].Reasons) { $required["$($item.Resource)|$broader"].Reasons.Add($reason) }
        }
        $required.Remove($key)
    }
}

$result = @($required.Values | Sort-Object Resource, Value | ForEach-Object {
        [pscustomobject]@{ Resource = $_.Resource; AppId = $_.AppId; Value = $_.Value; Reasons = @($_.Reasons) }
    })

if ($AsJson) { return ConvertTo-Json -InputObject $result -Depth 5 }
return $result
