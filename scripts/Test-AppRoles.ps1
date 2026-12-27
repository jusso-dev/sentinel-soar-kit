#Requires -Version 7.4
<#
.SYNOPSIS
    Read-only drift check of the SOAR identities' API app roles. Used by deploy-client.yml.
.DESCRIPTION
    Compares the Graph and WindowsDefenderATP app roles held by id-soar-responder (and, when given, Responder.Invoke
    on la-soar) with what the release needs for the client's enabled quick wins (Get-PermissionMap.ps1, the same map
    Grant-AppRoles.ps1 uses).

    Exit codes:
      0  everything required is granted (extra roles produce a warning only)
      1  something required is missing or can't be resolved, or -Strict and extra roles are granted

    Never writes. The caller needs Application.Read.All (app-only for the pipeline's deploy identity, or a
    delegated session for a human).

    The pipeline signs in with the deploy identity's OIDC token from `az`; pass -UseAzCliToken so the script gets a
    Graph token from the Azure CLI session instead of an interactive Connect-MgGraph.
.PARAMETER ConfigPath
    clients/<name>/soar.config.json.
.PARAMETER ResponderPrincipalId
    Principal (object) ID of id-soar-responder.
.PARAMETER LogicAppPrincipalId
    Optional. Principal ID of la-soar; checks it holds Responder.Invoke.
.PARAMETER ResponderAppClientId
    Optional. Responder app registration client ID; needed with -LogicAppPrincipalId.
.PARAMETER Strict
    Treat extra grants on id-soar-responder as drift (exit 1).
.PARAMETER AsJson
    Write a JSON report to the output instead of a table.
.PARAMETER UseAzCliToken
    Connect to Graph with a token from `az account get-access-token`. The token is never printed.
.EXAMPLE
    pwsh scripts/Test-AppRoles.ps1 -ConfigPath clients/<client>/soar.config.json -ResponderPrincipalId <guid> -AsJson
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ConfigPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ResponderPrincipalId,

    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $LogicAppPrincipalId,

    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ResponderAppClientId,

    [switch] $Strict,

    [switch] $AsJson,

    [switch] $UseAzCliToken
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "Config not found: $ConfigPath" }
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -AsHashtable
$map = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'SoarPermissionMap.psd1')

if ([bool]$LogicAppPrincipalId -ne [bool]$ResponderAppClientId) {
    throw 'Pass both -LogicAppPrincipalId and -ResponderAppClientId, or neither.'
}

if ($UseAzCliToken) {
    $token = Invoke-SoarAzCli -Arguments @('account', 'get-access-token', '--resource-type', 'ms-graph', '--query', 'accessToken', '-o', 'tsv') -Raw
    if ([string]::IsNullOrWhiteSpace($token)) {
        throw 'Azure CLI returned an empty Microsoft Graph access token.'
    }
    # NetworkCredential gives a SecureString without the token ever being written anywhere.
    $secure = [System.Net.NetworkCredential]::new('', $token.Trim()).SecurePassword
    Remove-Variable token
    $null = Connect-MgGraph -AccessToken $secure -NoWelcome
}
$null = Assert-SoarGraphConnection -TenantId $config['tenantId'] -RequiredScopes 'Application.Read.All'

$requirements = @(Get-SoarRequiredAssignment -ConfigPath $ConfigPath -ResponderPrincipalId $ResponderPrincipalId `
        -LogicAppPrincipalId $LogicAppPrincipalId -ResponderAppClientId $ResponderAppClientId)
$extraScope = @{ $ResponderPrincipalId = @($map.Resources.Graph.AppId, $map.Resources.WindowsDefenderATP.AppId) }
$state = @(Get-SoarAppRoleState -Requirements $requirements -ExtraScope $extraScope -Supersedes $map.Supersedes `
        -PrincipalLabels @{ $ResponderPrincipalId = 'id-soar-responder' })

$missing = @($state | Where-Object { $_.State -in 'Missing', 'Unresolvable' })
$extra = @($state | Where-Object State -EQ 'Extra')
$present = @($state | Where-Object State -EQ 'Present')

$ok = $missing.Count -eq 0 -and (-not $Strict -or $extra.Count -eq 0)
$report = [ordered]@{
    ok       = $ok
    strict   = [bool]$Strict
    client   = $config['client']
    tenantId = $config['tenantId']
    summary  = [ordered]@{ required = $requirements.Count; present = $present.Count; missing = $missing.Count; extra = $extra.Count }
    missing  = @($missing | ForEach-Object { [ordered]@{ principal = $_.Principal; resource = $_.Resource; value = $_.Value; state = $_.State; reasons = @($_.Reasons); detail = $_.Detail } })
    extra    = @($extra | ForEach-Object { [ordered]@{ principal = $_.Principal; resource = $_.Resource; value = $_.Value } })
    present  = @($present | ForEach-Object { [ordered]@{ principal = $_.Principal; resource = $_.Resource; value = $_.Value; satisfiedBy = $_.SatisfiedBy } })
}

if ($AsJson) {
    ConvertTo-Json -InputObject $report -Depth 6
}
else {
    $state | Sort-Object State, Principal, Resource, Value |
        Format-Table Principal, Resource, Value, State, SatisfiedBy -AutoSize | Out-String -Width 200 | Write-Host
}

foreach ($item in $missing) {
    Write-Warning "Missing: $($item.Principal) $($item.Resource) $($item.Value) ($($item.Reasons -join ', ')). $($item.Detail)".TrimEnd()
}
foreach ($item in $extra) {
    Write-Warning "Extra: $($item.Principal) holds $($item.Resource) $($item.Value), which the enabled quick wins don't need."
}
if ($missing.Count -gt 0) {
    Write-Warning 'Ask a client admin to run scripts/Grant-AppRoles.ps1 through PIM (DESIGN.md 10.9).'
}

exit ($ok ? 0 : 1)
