#Requires -Version 7.4
<#
.SYNOPSIS
    Sets the release one client environment should run, in clients/<client>/release.json.
.DESCRIPTION
    Only changes the file. Merging the change is what deploys it (docs/gitops.md). Use it to update by hand, or to go
    back to an earlier release.
.EXAMPLE
    ./scripts/Set-ClientRelease.ps1 -Client acme -Environment pilot -Version v1.3.0
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidateSet('dev', 'pilot', 'prod')]
    [string] $Environment,

    [Parameter(Mandatory)]
    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string] $Version,

    [datetime] $Date = (Get-Date).ToUniversalTime(),

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$path = Join-Path $Root "clients/$Client/release.json"
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "clients/$Client/release.json not found. Copy it from clients/_template." }
$release = Read-SoarJson -Path $path
if (-not $release.environments.Contains($Environment)) { throw "clients/$Client/release.json has no $Environment environment." }

$release.environments[$Environment]['version'] = $Version
$release.environments[$Environment]['since'] = $Date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
if ($PSCmdlet.ShouldProcess("clients/$Client/release.json", "Set $Environment to $Version")) {
    Write-SoarJson -Path $path -Value $release
}
