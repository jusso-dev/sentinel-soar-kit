#Requires -Version 7.4
<#
.SYNOPSIS
    Stops a deployment or a playbook publish that would put an older commit over a newer one.
.DESCRIPTION
    Read-only. Two merges close together can reach a client in either order, and running a failed job again uses the commit
    it first ran with. Either would bring back old settings, a looser mode for example, until GitOps next compares.

    Exits 1 when a commit after this one was already deployed or published here, or was tried. If GitHub can't say, it warns
    and lets the deployment go on: GitOps corrects a wrong order within hours, and a needed deployment mustn't wait for this.
.PARAMETER Repository
    owner/name.
.PARAMETER Environments
    The GitHub environments whose deployments put settings or playbooks on this client environment.
.PARAMETER Commit
    The commit about to be deployed.
.PARAMETER DeploymentsPath
    JSON from Get-DeploymentState.ps1, instead of asking GitHub.
#>
[CmdletBinding()]
param(
    [string] $Repository,

    [string[]] $Environments = @(),

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string] $Commit,

    [string] $DeploymentsPath,

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

try {
    $json = $DeploymentsPath ? (Get-Content -LiteralPath $DeploymentsPath -Raw) : (& (Join-Path $PSScriptRoot 'Get-DeploymentState.ps1') -Repository $Repository -Environments $Environments)
    $records = @(($json | ConvertFrom-Json -AsHashtable).Values | ForEach-Object { $_ })
}
catch {
    Write-Output "::warning::Couldn't check whether something newer is live: $("$_" -replace '\s+', ' ')"
    exit 0
}

$newer = Find-SoarNewerDeployment -Root $Root -Commit $Commit -Deployments $records
if ($newer) {
    Write-Output "::error::Commit $($newer.sha.Substring(0, 7)) was already deployed or tried here, and this run is from an older one, $($Commit.Substring(0, 7)). Nothing was changed. Run gitops.yml instead: it uses what's on main now."
    exit 1
}
Write-Output 'Nothing newer was deployed here.'
exit 0
