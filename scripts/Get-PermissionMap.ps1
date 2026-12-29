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
        Reasons   always, quickWins.phishing, playbooks.ransomware, ...

    JSON playbooks the client has switched on ("playbooks" in the config, any mode but Off) add the roles their
    actions and facts need. DryRun counts too, so a playbook has its permissions before it's allowed to act.

    Quick-win toggles can be booleans ("phishing": true) or objects with an "enabled" property, so the C# side can
    grow per-quick-win settings without breaking this script. An enabled quick win that the map doesn't know is
    reported with a warning and grants nothing.

    Read-only. Makes no network calls.
.PARAMETER ConfigPath
    Path to clients/<name>/soar.config.json.
.PARAMETER Root
    Repo root, for the playbooks folder. Defaults to the parent of this script's folder.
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
    [string] $Root = (Join-Path $PSScriptRoot '..'),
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

$mdeSetting = Get-ConfigValue -Config $config -Path 'licences.defenderForEndpointPlan'
$mdePlan = if ($mdeSetting.Found -and $null -ne $mdeSetting.Value) { [int]$mdeSetting.Value } else { 2 }
$entraP2Setting = Get-ConfigValue -Config $config -Path 'licences.entraIdP2'
$hasEntraP2 = if ($entraP2Setting.Found -and $null -ne $entraP2Setting.Value) { [bool]$entraP2Setting.Value } else { $true }
$entraP2Roles = @('IdentityRiskyUser.Read.All', 'IdentityRiskyUser.ReadWrite.All', 'IdentityRiskEvent.Read.All')

# Value -> reasons, per resource. Ordered so output is stable.
$required = [ordered]@{}
function Add-Requirement {
    param([string] $Resource, [string[]] $Values, [string] $Reason)

    if ($mdePlan -lt 1 -and $Resource -eq 'WindowsDefenderATP') { return }
    foreach ($value in $Values) {
        if (-not $hasEntraP2 -and $Resource -eq 'Graph' -and $value -in $entraP2Roles) { continue }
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
# One the config doesn't mention is on, as it is for the responder and Bicep. A client whose config is older than a quick
# win would otherwise have it running with no permission, and the drift check would call that right.
$enabled = @(@($quickWins.Keys) + @($map.QuickWins.Keys | Where-Object { -not $quickWins.Contains($_) }) |
        Where-Object { -not $quickWins.Contains($_) -or (Test-QuickWinEnabled $quickWins[$_]) } | Sort-Object)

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

function Add-MapEntry {
    param([string] $Section, [string] $Name, [string] $Reason)

    if (-not $map[$Section].ContainsKey($Name)) {
        Write-Warning "$Reason uses $($Section.ToLowerInvariant().TrimEnd('s')) '$Name', which SoarPermissionMap.psd1 doesn't list, so no API roles are requested for it."
        return
    }
    $entry = $map[$Section][$Name]
    foreach ($resource in $entry.Keys | Sort-Object) {
        Add-Requirement -Resource $resource -Values $entry[$resource] -Reason $Reason
    }
}

$playbooks = if ($config.Contains('playbooks') -and $config['playbooks'] -is [System.Collections.IDictionary]) { $config['playbooks'] } else { @{} }
$running = @($playbooks.Keys | Where-Object { $playbooks[$_] -ne 'Off' } | Sort-Object)
if ($running.Count -gt 0) {
    $catalog = Get-Content -LiteralPath (Join-Path $Root 'playbooks/catalog.json') -Raw | ConvertFrom-Json -AsHashtable
    $actions = @{}
    foreach ($a in $catalog.actions) { $actions[$a.name] = $a }

    foreach ($id in $running) {
        if ($id -cnotmatch '^[a-z][a-z0-9]*(-[a-z0-9]+)*$') {
            Write-Warning "playbooks.$id isn't a valid playbook ID; no API roles requested for it."
            continue
        }
        # The client's own copy wins over the library's, as in the bundle.
        $file = @((Join-Path (Split-Path -Parent $ConfigPath) "playbooks/$id.json"), (Join-Path $Root "playbooks/$id.json")) |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $file) {
            Write-Warning "playbooks.$id is switched on but there's no playbook called '$id'; no API roles requested for it."
            continue
        }

        $playbook = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -AsHashtable
        $reason = "playbooks.$id"
        foreach ($step in $playbook.steps) {
            Add-MapEntry -Section Actions -Name $step.do -Reason $reason
            $action = $actions[$step.do]
            if (-not $action) { continue }
            $target = if ($step.Contains('to')) { $action.targets | Where-Object { $_.name -eq $step.to } | Select-Object -First 1 } else { $action.targets[0] }
            $targetSources = if ($target) { @($target.sources) } else { @() }
            foreach ($source in (@($action.sources) + $targetSources) | Where-Object { $_ }) { Add-MapEntry -Section Sources -Name $source -Reason $reason }
        }

        # Facts appear as "fact": "user.riskLevel" or {{user.riskLevel}}, both inside the steps.
        $text = $playbook.steps | ConvertTo-Json -Depth 30 -Compress
        foreach ($fact in $catalog.facts | Where-Object { $_.source }) {
            if ($text -match "(`"|\{\{\s*)$([regex]::Escape($fact.name))(`"|\s*\}\})") {
                Add-MapEntry -Section Sources -Name $fact.source -Reason $reason
            }
        }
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
