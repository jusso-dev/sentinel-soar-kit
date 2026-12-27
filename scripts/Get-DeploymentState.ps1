#Requires -Version 7.4
<#
.SYNOPSIS
    Reads what GitHub knows about each client environment's deployments, as JSON for Get-GitOpsPlan.ps1 and
    Get-UpdatePlan.ps1.
.DESCRIPTION
    GitHub records a deployment, with its commit and result, for every job that names an environment. That record is
    how GitOps knows what's live, so nothing has to be written back to the repo and no job needs Azure access to plan.

    Output: { "<environment>": [ { "sha": "...", "state": "success", "createdAt": "...", "updatedAt": "..." }, ... newest first ], ... }

    updatedAt is when it reached that state. A deployment can wait days for approval, so the one that finished last isn't
    always the one that started last.

    Uses the GitHub CLI with the caller's token (deployments: read).
.PARAMETER Repository
    owner/name.
.PARAMETER Environments
    GitHub environment names.
.PARAMETER Last
    How many recent deployments to read for each.
#>
[CmdletBinding()]
[OutputType([string])]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')]
    [string] $Repository,

    [string[]] $Environments = @(),

    [ValidateRange(1, 100)]
    [int] $Last = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-GitHubApi {
    param([string] $Path)
    $output = & gh api $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "GitHub API $Path failed: $output" }
    return ($output -join "`n") | ConvertFrom-Json -AsHashtable
}

$invariant = [cultureinfo]::InvariantCulture
$state = [ordered]@{}
foreach ($name in $Environments | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique) {
    $deployments = @(Invoke-GitHubApi "repos/$Repository/deployments?environment=$([uri]::EscapeDataString($name))&per_page=$Last")
    $state[$name] = @($deployments | Sort-Object { [datetimeoffset]::Parse($_.created_at, $invariant) } -Descending | ForEach-Object {
            # The API doesn't promise an order, so take the latest by time, breaking same-second ties by status ID. No status yet means it's just been created.
            $latest = @(Invoke-GitHubApi "repos/$Repository/deployments/$($_.id)/statuses?per_page=100") |
                Sort-Object { [datetimeoffset]::Parse($_.created_at, $invariant) }, { [long]$_['id'] } | Select-Object -Last 1
            $created = [datetimeoffset]::Parse($_.created_at, $invariant).ToUniversalTime().ToString('o', $invariant)
            [ordered]@{ sha = $_.sha; state = $latest ? $latest.state : 'pending'; createdAt = $created
                updatedAt = $latest ? [datetimeoffset]::Parse($latest.created_at, $invariant).ToUniversalTime().ToString('o', $invariant) : $created }
        })
}
return ConvertTo-Json -InputObject $state -Depth 5
