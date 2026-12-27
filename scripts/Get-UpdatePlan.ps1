#Requires -Version 7.4
<#
.SYNOPSIS
    Decides which client environments should move to a newer release of the kit, and why the others shouldn't yet.
.DESCRIPTION
    Read-only. For each environment in clients/*/release.json:

      - updates.automatic must be true and updates.pause empty.
      - The release must be published, not a draft or pre-release, and at least updates.waitDays old.
      - The step must be allowed: updates.allow is patch, minor or major. Never backwards.
      - An environment that follows another only takes the release running there, once it has run for soakDays and its
        last deployment succeeded.

    An environment with no version yet is left alone: the first deployment is started by hand.
.PARAMETER ReleasesPath
    JSON from: gh release list --json tagName,publishedAt,isDraft,isPrerelease
.PARAMETER DeploymentsPath
    JSON from Get-DeploymentState.ps1. Without it, whether a followed environment is healthy isn't checked.
.PARAMETER Client
    One client only.
.PARAMETER Now
    For tests.
.OUTPUTS
    One object per environment: Client, Environment, From, To (null when it stays), Merge and Reason.
.EXAMPLE
    ./scripts/Get-UpdatePlan.ps1 -ReleasesPath releases.json | Format-Table
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ReleasesPath,

    [string] $DeploymentsPath,

    [string] $Client,

    [string] $Root = (Join-Path $PSScriptRoot '..'),

    [datetime] $Now = (Get-Date).ToUniversalTime()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

function Get-Setting {
    param([System.Collections.IDictionary] $From, [string] $Name, $Default)
    return $From.Contains($Name) ? $From[$Name] : $Default
}

$releases = @(Get-Content -LiteralPath $ReleasesPath -Raw | ConvertFrom-Json -AsHashtable |
        Where-Object { -not $_.isDraft -and -not $_.isPrerelease -and (ConvertTo-SoarVersion $_.tagName) } |
        ForEach-Object { [pscustomobject]@{ Tag = $_.tagName; Version = ConvertTo-SoarVersion $_.tagName; Published = ([datetime]$_.publishedAt).ToUniversalTime() } } |
        Sort-Object Version -Descending)
$deployments = $DeploymentsPath ? (Get-Content -LiteralPath $DeploymentsPath -Raw | ConvertFrom-Json -AsHashtable) : $null

function Test-Step {
    param([version] $From, [version] $To, [string] $Allow)
    if ($To -le $From) { return $false }
    switch ($Allow) {
        'patch' { return $To.Major -eq $From.Major -and $To.Minor -eq $From.Minor }
        'minor' { return $To.Major -eq $From.Major }
        default { return $true }
    }
}

function Get-Decision {
    # Sets $Result.To when the environment should move, and returns the reason either way.
    param(
        [System.Collections.IDictionary] $Result, [System.Collections.IDictionary] $Settings, [System.Collections.IDictionary] $Environments,
        [bool] $Automatic, [string] $Pause, [string] $Allow, [int] $WaitDays, [datetime] $Today
    )

    $current = ConvertTo-SoarVersion $Settings.version
    if (-not $current) { return 'No version yet. Start the first deployment by hand.' }
    if (-not $Automatic) { return 'Automatic updates are off.' }
    if ($Pause) { return "Paused: $Pause" }

    $newer = @($releases | Where-Object { $_.Version -gt $current })
    if ($newer.Count -eq 0) { return 'Up to date.' }

    $follows = Get-Setting -From $Settings -Name 'follows' -Default ''
    if ($follows) {
        if (-not $Environments.Contains($follows)) { return "It follows $follows, which this client doesn't have." }
        $leader = $Environments[$follows]
        $candidate = $newer | Where-Object Tag -EQ $leader.version | Select-Object -First 1
        if (-not $candidate) { return "Waiting for $follows to run a newer release." }
        $soak = [int](Get-Setting -From $Settings -Name 'soakDays' -Default 7)
        $since = Get-Setting -From $leader -Name 'since' -Default ''
        if (-not $since) { return "$($leader.version) has no `"since`" date in $follows, so its time there isn't known." }
        $ready = [datetime]::ParseExact($since, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture).AddDays($soak)
        if ($Today -lt $ready) { return "$($leader.version) must run in $follows for $soak days. Ready on $($ready.ToString('yyyy-MM-dd'))." }
        if ($null -ne $deployments) {
            $items = @($deployments["$($Result.Client)-$follows"] | Where-Object { $_ })
            $hasTime = @($items | Where-Object { $_['updatedAt'] -or $_['createdAt'] }).Count -gt 0
            $last = if ($hasTime) {
                $items | Sort-Object { [datetime]($_['updatedAt'] ?? $_['createdAt'] ?? [datetime]::MinValue) } -Descending | Select-Object -First 1
            }
            else {
                $items | Select-Object -First 1
            }
            if (-not $last -or $last.state -ne 'success') { return "The last deployment to $follows didn't succeed ($($last ? $last.state : 'none found'))." }
        }
        if (-not (Test-Step -From $current -To $candidate.Version -Allow $Allow)) { return "$($candidate.Tag) is a bigger step than `"$Allow`" allows." }
        $Result.To = $candidate.Tag
        return "$($candidate.Tag) has run in $follows since $since."
    }

    $allowed = @($newer | Where-Object { Test-Step -From $current -To $_.Version -Allow $Allow })
    if ($allowed.Count -eq 0) { return "$($newer[0].Tag) is a bigger step than `"$Allow`" allows. Move to it by hand." }
    $old = @($allowed | Where-Object { $_.Published.AddDays($WaitDays) -le $Today })
    if ($old.Count -eq 0) { return "$($allowed[0].Tag) came out on $($allowed[0].Published.ToString('yyyy-MM-dd')). It waits $WaitDays days." }
    $Result.To = $old[0].Tag
    return "$($old[0].Tag) has been out since $($old[0].Published.ToString('yyyy-MM-dd'))."
}

$files = @(Get-ChildItem -Path (Join-Path $Root 'clients') -Filter 'release.json' -Recurse -Depth 1 | Where-Object { $_.Directory.Name -ne '_template' } | Sort-Object FullName)
foreach ($file in $files) {
    $name = $file.Directory.Name
    if ($Client -and $name -ne $Client) { continue }
    $release = Read-SoarJson -Path $file.FullName
    $updates = $release.updates
    $allow = Get-Setting -From $updates -Name 'allow' -Default 'minor'
    $waitDays = [int](Get-Setting -From $updates -Name 'waitDays' -Default 3)
    $pause = Get-Setting -From $updates -Name 'pause' -Default ''

    foreach ($environment in $release.environments.Keys) {
        $settings = $release.environments[$environment]
        $result = [ordered]@{ Client = $name; Environment = $environment; From = $settings.version; To = $null; Merge = (Get-Setting -From $updates -Name 'merge' -Default 'review'); Reason = '' }

        $result.Reason = Get-Decision -Result $result -Settings $settings -Environments $release.environments -Automatic $updates.automatic `
            -Pause $pause -Allow $allow -WaitDays $waitDays -Today $Now
        [pscustomobject]$result
    }
}
