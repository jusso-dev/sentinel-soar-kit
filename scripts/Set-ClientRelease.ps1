#Requires -Version 7.4
<#
.SYNOPSIS
    Sets the release one client environment should run, in clients/<client>/release.json.
.DESCRIPTION
    Only changes files. Merging the change is what deploys it (docs/gitops.md). Use it to update by hand, or to go
    back to an earlier release.

    The deployment needs the parameter file that belongs to the release, so params.<environment>.bicepparam is replaced
    with that release's, unless somebody edited it. That needs the release's tag: run git fetch --tags first.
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

$was = $release.environments[$Environment]['version']
$release.environments[$Environment]['version'] = $Version
$release.environments[$Environment]['since'] = $Date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
if ($PSCmdlet.ShouldProcess("clients/$Client/release.json", "Set $Environment to $Version")) {
    Write-SoarJson -Path $path -Value $release
}

$name = "params.$Environment.bicepparam"
$file = Join-Path $Root "clients/$Client/$name"
$wanted = Get-SoarReleaseFile -Root $Root -Release $Version -Path "clients/_template/$name"
if (-not $wanted) {
    Write-Warning "$Version isn't in this checkout, so clients/$Client/$name stays as it is. Run git fetch --tags and this again, or scripts/Test-ClientConfig.ps1 to see whether it fits."
}
elseif (Test-Path -LiteralPath $file) {
    $plain = { param($Text) "$Text".Replace("`r`n", "`n").TrimEnd() }
    $current = & $plain (Get-Content -LiteralPath $file -Raw)
    $templates = @(Get-SoarReleaseFile -Root $Root -Release $was -Path "clients/_template/$name")
    $template = Join-Path $Root "clients/_template/$name"
    if (Test-Path -LiteralPath $template) { $templates += Get-Content -LiteralPath $template -Raw }
    if ($current -ceq (& $plain $wanted)) { return }
    if ($current -cnotin @($templates | ForEach-Object { & $plain $_ })) {
        Write-Warning "clients/$Client/$name was edited, so it stays as it is. Compare it with: git show ${Version}:clients/_template/$name"
    }
    elseif ($PSCmdlet.ShouldProcess("clients/$Client/$name", "Use the one from $Version")) {
        [System.IO.File]::WriteAllText((Resolve-Path -LiteralPath $file), $wanted)
    }
}
