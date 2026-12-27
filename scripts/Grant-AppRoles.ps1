#Requires -Version 7.4
<#
.SYNOPSIS
    Grants the Graph and WindowsDefenderATP app roles the SOAR identities need. Run by a client admin through PIM.
.DESCRIPTION
    DESIGN.md 10.9: the pipeline never grants Graph app roles (that needs AppRoleAssignment.ReadWrite.All). A client
    Privileged Role Administrator runs this at onboarding and whenever the enabled quick wins change.

    Grants:
      - id-soar-responder: the roles Get-PermissionMap.ps1 lists for the enabled quick wins in -ConfigPath, and
        nothing more.
      - la-soar (Logic App managed identity): Responder.Invoke on the responder app registration.
      - optionally the deploy identity (gh-deploy-<client>): Application.Read.All so the pipeline's
        Test-AppRoles.ps1 can read grants, and with -DeploySmokeTest also Responder.Invoke for the smoke test.

    Role IDs are resolved by value from each resource service principal in the tenant. Assignments that already
    exist are skipped. It never removes anything: roles granted but no longer needed are listed so the admin can
    remove them deliberately (Test-AppRoles.ps1 reports them too).

    -WhatIf lists what would be granted and makes no change.

    Connect first, as the admin (Privileged Role Administrator, activated through PIM):
        Connect-MgGraph -TenantId <client tenant ID> -Scopes AppRoleAssignment.ReadWrite.All,Application.Read.All
.PARAMETER ConfigPath
    clients/<name>/soar.config.json. Its tenantId must match the signed-in tenant.
.PARAMETER ResponderPrincipalId
    Principal (object) ID of the id-soar-responder user-assigned managed identity.
.PARAMETER LogicAppPrincipalId
    Principal (object) ID of the la-soar system-assigned managed identity.
.PARAMETER ResponderAppClientId
    Application (client) ID of the responder app registration (New-ResponderAppRegistration.ps1 output).
.PARAMETER DeployPrincipalId
    Optional. Service principal object ID of gh-deploy-<client>.
.PARAMETER DeploySmokeTest
    With -DeployPrincipalId, also give the deploy identity Responder.Invoke so deploy-client.yml can run its
    smoke test. Its app ID must then also be in callers.allowedAppIds. See the warning in the output.
.PARAMETER AsJson
    Emit the plan and results as JSON.
.EXAMPLE
    ./scripts/Grant-AppRoles.ps1 -ConfigPath clients/<client>/soar.config.json `
        -ResponderPrincipalId <guid> -LogicAppPrincipalId <guid> -ResponderAppClientId <guid> -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [string] $ConfigPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ResponderPrincipalId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $LogicAppPrincipalId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ResponderAppClientId,

    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $DeployPrincipalId,

    [switch] $DeploySmokeTest,

    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "Config not found: $ConfigPath" }
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -AsHashtable
$map = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'SoarPermissionMap.psd1')

$null = Assert-SoarGraphConnection -TenantId $config['tenantId'] -RequiredScopes 'AppRoleAssignment.ReadWrite.All', 'Application.Read.All'

if ($ResponderPrincipalId -eq $LogicAppPrincipalId) {
    throw 'ResponderPrincipalId and LogicAppPrincipalId are the same. The design keeps them separate (DESIGN.md 8).'
}
if ($DeployPrincipalId -and ($DeployPrincipalId -eq $ResponderPrincipalId -or $DeployPrincipalId -eq $LogicAppPrincipalId)) {
    throw 'DeployPrincipalId must be separate from ResponderPrincipalId and LogicAppPrincipalId (DESIGN.md 8).'
}
if ($DeploySmokeTest -and -not $DeployPrincipalId) {
    throw '-DeploySmokeTest needs -DeployPrincipalId.'
}

# Fail early on a wrong ID (for example a client ID passed as a principal ID).
$principals = @{
    $ResponderPrincipalId = Get-SoarPrincipal -ObjectId $ResponderPrincipalId -Label 'ResponderPrincipalId'
    $LogicAppPrincipalId  = Get-SoarPrincipal -ObjectId $LogicAppPrincipalId -Label 'LogicAppPrincipalId'
}
if ($DeployPrincipalId) {
    $principals[$DeployPrincipalId] = Get-SoarPrincipal -ObjectId $DeployPrincipalId -Label 'DeployPrincipalId'
}
foreach ($id in @($ResponderPrincipalId, $LogicAppPrincipalId)) {
    if ($principals[$id]['servicePrincipalType'] -ne 'ManagedIdentity') {
        Write-Warning "$($principals[$id]['displayName']) ($id) isn't a managed identity (type $($principals[$id]['servicePrincipalType']))."
    }
}

$requirements = @(Get-SoarRequiredAssignment -ConfigPath $ConfigPath -ResponderPrincipalId $ResponderPrincipalId `
        -LogicAppPrincipalId $LogicAppPrincipalId -ResponderAppClientId $ResponderAppClientId `
        -DeployPrincipalId $DeployPrincipalId -DeploySmokeTest:$DeploySmokeTest)

$extraScope = @{ $ResponderPrincipalId = @($map.Resources.Graph.AppId, $map.Resources.WindowsDefenderATP.AppId) }
$state = @(Get-SoarAppRoleState -Requirements $requirements -ExtraScope $extraScope -Supersedes $map.Supersedes `
        -PrincipalLabels @{ $ResponderPrincipalId = 'id-soar-responder' })

$unresolvable = @($state | Where-Object State -EQ 'Unresolvable')
if ($unresolvable.Count -gt 0) {
    $unresolvable | ForEach-Object { Write-Warning "$($_.Principal): $($_.Detail)" }
    throw 'Some roles cannot be resolved in this tenant (see warnings). Nothing was granted.'
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($item in $state) {
    $outcome = switch ($item.State) {
        'Present' { 'exists' }
        'Extra' { 'extra (not removed)' }
        default { 'missing' }
    }

    if ($item.State -eq 'Missing') {
        $target = "$($item.Principal) ($($item.PrincipalId))"
        if ($PSCmdlet.ShouldProcess($target, "Grant $($item.Resource) app role $($item.Value)")) {
            $null = Invoke-SoarGraphWrite -Method POST -Uri "v1.0/servicePrincipals/$($item.ResourceId)/appRoleAssignedTo" -Body @{
                principalId = $item.PrincipalId
                resourceId  = $item.ResourceId
                appRoleId   = $item.AppRoleId
            }
            $outcome = 'granted'
        }
        else {
            $outcome = 'would grant'
        }
    }

    $results.Add([pscustomobject]@{
            Principal = $item.Principal
            Resource  = $item.Resource
            Value     = $item.Value
            Outcome   = $outcome
            Reasons   = ($item.Reasons -join ', ')
        })
}

if ($DeploySmokeTest) {
    Write-Warning ("The deploy identity now holds $($map.ResponderApp.InvokeRole). If its app ID is in callers.allowedAppIds, " +
        'anyone who can run the deploy workflow can post incidents to the responder. Keep the mode at DryRun or ApprovalOnly ' +
        'while it does, or remove the role after the smoke test.')
}
$extras = @($results | Where-Object Outcome -Like 'extra*')
if ($extras.Count -gt 0) {
    Write-Warning "id-soar-responder holds $($extras.Count) role(s) the enabled quick wins don't need: $(($extras.Value) -join ', '). Remove them in Entra if they're not wanted."
}

if ($AsJson) { return ConvertTo-Json -InputObject @($results) -Depth 4 }
return $results
