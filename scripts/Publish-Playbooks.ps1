#Requires -Version 7.4
<#
.SYNOPSIS
    Builds one client's playbook bundle and puts it where the responder reads it. Live in about a minute, no restart.
.DESCRIPTION
    Used by deploy-client.yml and sync-playbooks.yml, on the client's own runner. The bundle is built by the soar tool
    from the release this client runs, so a playbook that needs a newer release fails here, with a reason, instead of
    being rejected by the responder later.

    The upload goes to the blob named by the Function app's own Soar__Clients__PlaybookBundleUrl setting, with the
    deploy identity (Storage Blob Data Contributor on that container only), and is read back to check it.
.PARAMETER Client
    Client folder name.
.PARAMETER ResourceGroup
    SOAR resource group.
.PARAMETER FunctionAppName
    Responder Function app.
.PARAMETER SoarTool
    Path to the soar executable from the client's release.
.PARAMETER Commit
    Commit the playbooks come from. Shown on every incident comment.
.PARAMETER Attempts
    How many times to try the upload, 30 seconds apart. The first deployment grants the deploy identity its role on the
    container in the same run, and Azure can take a few minutes to honour it.
.EXAMPLE
    ./scripts/Publish-Playbooks.ps1 -Client acme -ResourceGroup rg-soar-prod -FunctionAppName func-soar-acme -SoarTool ./soar -Commit $env:GITHUB_SHA
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidatePattern('^[-\w\._\(\)]{1,90}$')]
    [string] $ResourceGroup,

    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{1,59}$')]
    [string] $FunctionAppName,

    [Parameter(Mandatory)]
    [string] $SoarTool,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string] $Commit,

    [ValidateRange(1, 20)]
    [int] $Attempts = 1,

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

if (-not (Test-Path -LiteralPath $SoarTool -PathType Leaf)) { throw "Soar tool not found: $SoarTool" }

$work = Join-Path ([System.IO.Path]::GetTempPath()) "soar-playbooks-$([guid]::NewGuid())"
$null = New-Item -ItemType Directory -Path $work
try {
    $bundle = Join-Path $work 'playbooks.json'
    & $SoarTool bundle --root $Root --client $Client --commit $Commit --out $bundle
    if ($LASTEXITCODE -ne 0) { throw "The playbooks for $Client can't be published. See the reasons above." }

    $url = Invoke-SoarAzCli -Raw -Arguments @('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $FunctionAppName,
        '--query', "[?name=='Soar__Clients__PlaybookBundleUrl'].value | [0]", '-o', 'tsv')
    if ("$url".Trim() -notmatch '^https://([a-z0-9]{3,24})\.blob\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn|cloudapi\.de)/([a-z0-9-]{3,63})/([A-Za-z0-9._/-]+)$' -or $Matches[3] -match '(^|/)\.\.(/|$)') {
        throw "$FunctionAppName has no usable Soar__Clients__PlaybookBundleUrl setting. Deploy a release that supports JSON playbooks first."
    }
    $blob = @('--account-name', $Matches[1], '--container-name', $Matches[2], '--name', $Matches[3], '--auth-mode', 'login')

    $playbooks = @((Read-SoarJson -Path $bundle).playbooks)
    $list = $playbooks.Count -eq 0 ? 'none' : (@($playbooks | ForEach-Object { "$($_.definition.id) ($($_.mode))" }) -join ', ')
    if (-not $PSCmdlet.ShouldProcess("$FunctionAppName ($Client)", "Publish playbooks: $list")) { return }

    for ($attempt = 1; ; $attempt++) {
        try {
            $null = Invoke-SoarAzCli -Arguments (@('storage', 'blob', 'upload', '--file', $bundle, '--content-type', 'application/json', '--overwrite', 'true', '--no-progress', '-o', 'none') + $blob)
            break
        }
        catch {
            if ($attempt -ge $Attempts) { throw }
            Write-Host "Upload attempt $attempt failed. Trying again in 30 seconds."
            Start-Sleep -Seconds 30
        }
    }

    $check = Join-Path $work 'check.json'
    $null = Invoke-SoarAzCli -Arguments (@('storage', 'blob', 'download', '--file', $check, '--no-progress', '-o', 'none') + $blob)
    if ((Get-FileHash -LiteralPath $check).Hash -ne (Get-FileHash -LiteralPath $bundle).Hash) {
        throw 'What was read back from storage differs from what was uploaded. Another publish may be running. Run this again.'
    }
    Write-Host "Published to ${Client}: $list. Live within about a minute."
}
finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
