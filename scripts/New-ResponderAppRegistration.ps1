#Requires -Version 7.4
<#
.SYNOPSIS
    Creates (or finds) the responder's Entra app registration in a client tenant. Run once per client.
.DESCRIPTION
    Run by a client admin (Application Administrator or Cloud Application Administrator, through PIM) at onboarding.
    The registration is what Easy Auth on the responder Function app validates tokens against, and what defines
    the Responder.Invoke app role that callers (the Logic App managed identity) must hold (DESIGN.md 8, 10.4).

    It creates, idempotently:
      - an app registration "soar-responder-<client>", single tenant (AzureADMyOrg)
      - identifier URI api://soar-responder-<client>
      - app role Responder.Invoke, allowedMemberTypes Application only
      - its service principal, with appRoleAssignmentRequired = true so only principals holding the role get tokens
      - requestedAccessTokenVersion = 2

    Re-running changes nothing that's already right. It never deletes roles, URIs or credentials and never creates
    a secret: callers use managed identities.

    Identifier URI note: Entra now restricts custom identifier URIs ("api://<string>") on apps that take v1.0
    tokens (Microsoft Learn: identifier-uri-restrictions). Apps with requestedAccessTokenVersion = 2 are exempt from
    both the default and the stricter nonDefaultUriAddition policy, which is why the script sets v2 tokens before
    adding the URI. If the tenant still refuses it, re-run with -UseDefaultIdentifierUri to use api://<appId>.

    Outputs the values for the "deployment" block of clients/<client>/soar.config.json.

    Connect first, as the admin:
        Connect-MgGraph -TenantId <client tenant ID> -Scopes Application.ReadWrite.All
.PARAMETER Client
    Client short name (same as the clients/<name> folder).
.PARAMETER TenantId
    Client tenant ID. The script refuses to run against any other tenant.
.PARAMETER DisplayName
    Defaults to soar-responder-<client>.
.PARAMETER UseDefaultIdentifierUri
    Use api://<appId> instead of api://soar-responder-<client>.
.PARAMETER AsJson
    Emit the result as JSON.
.EXAMPLE
    ./scripts/New-ResponderAppRegistration.ps1 -Client <client> -TenantId <tenant-guid> -WhatIf
.EXAMPLE
    ./scripts/New-ResponderAppRegistration.ps1 -Client <client> -TenantId <tenant-guid>
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $TenantId,

    [string] $DisplayName,

    [switch] $UseDefaultIdentifierUri,

    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$map = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'SoarPermissionMap.psd1')
$roleValue = $map.ResponderApp.InvokeRole
if (-not $DisplayName) { $DisplayName = "soar-responder-$Client" }
$customUri = "api://soar-responder-$Client"

$null = Assert-SoarGraphConnection -TenantId $TenantId -RequiredScopes 'Application.ReadWrite.All'

$actions = [System.Collections.Generic.List[string]]::new()

# 1. Application. Matched by display name; more than one is ambiguous and needs a human.
$escapedName = $DisplayName.Replace("'", "''")
$filter = [uri]::EscapeDataString("displayName eq '$escapedName'")
$apps = @(Get-SoarGraphAll -Uri "v1.0/applications?`$filter=$filter&`$select=id,appId,displayName,signInAudience,identifierUris,appRoles,api")
if ($apps.Count -gt 1) {
    throw "Found $($apps.Count) applications named '$DisplayName'. Remove the duplicates or pass -DisplayName."
}

$app = if ($apps.Count -eq 1) { $apps[0] } else { $null }
$whatIfOnly = $false
$created = $false

if ($null -eq $app) {
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Create single-tenant app registration')) {
        $app = Invoke-SoarGraphWrite -Method POST -Uri 'v1.0/applications' -Body @{
            displayName    = $DisplayName
            signInAudience = 'AzureADMyOrg'
            api            = @{ requestedAccessTokenVersion = 2 }
            notes          = "Sentinel SOAR kit responder for client '$Client'. Created by New-ResponderAppRegistration.ps1."
        }
        $created = $true
        $actions.Add('created application')
    }
    else {
        $whatIfOnly = $true
        $actions.Add('would create application')
    }
}
elseif ($app['signInAudience'] -ne 'AzureADMyOrg') {
    throw "Application '$DisplayName' has signInAudience '$($app['signInAudience'])'. The responder must be single tenant; fix it by hand."
}

if ($whatIfOnly) {
    $actions.Add("would set requestedAccessTokenVersion 2, add app role $roleValue, identifier URI $customUri and a service principal")
    $result = [pscustomobject]@{
        Client                    = $Client
        TenantId                  = $TenantId
        DisplayName               = $DisplayName
        ResponderAppClientId      = $null
        ResponderAppObjectId      = $null
        ResponderAppIdUri         = $customUri
        ResponderServicePrincipal = $null
        InvokeRoleId              = $null
        Actions                   = @($actions)
    }
    if ($AsJson) { return $result | ConvertTo-Json -Depth 4 }
    return $result
}

$appObjectId = $app['id']
$appId = $app['appId']

# 2. v2 access tokens (also exempts the app from the identifier URI restrictions).
$api = if ($app.ContainsKey('api') -and $app['api']) { $app['api'] } else { @{} }
if ($api['requestedAccessTokenVersion'] -ne 2) {
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Set requestedAccessTokenVersion to 2')) {
        $null = Invoke-SoarGraphWrite -Method PATCH -Uri "v1.0/applications/$appObjectId" -JustCreated:$created -Body @{ api = @{ requestedAccessTokenVersion = 2 } }
        $actions.Add('set requestedAccessTokenVersion 2')
    }
}

# 3. App role. Existing roles are kept as they are; PATCH replaces the whole collection.
$roles = @($app['appRoles'] | Where-Object { $_ })
$role = @($roles | Where-Object { $_['value'] -ceq $roleValue })
if ($role.Count -eq 1) {
    $roleId = $role[0]['id']
    if ('Application' -notin @($role[0]['allowedMemberTypes']) -or -not $role[0]['isEnabled']) {
        throw "App role $roleValue exists but isn't an enabled Application role. Fix it by hand; the script won't change an existing role."
    }
}
elseif ($role.Count -gt 1) {
    throw "Application '$DisplayName' has $($role.Count) app roles with value $roleValue. Remove the duplicates by hand."
}
else {
    $roleId = [guid]::NewGuid().ToString()
    $newRole = @{
        id                 = $roleId
        value              = $roleValue
        displayName        = 'Invoke the SOAR responder'
        description        = 'Lets a managed identity (the SOAR Logic App) call the responder Function app.'
        allowedMemberTypes = @('Application')
        isEnabled          = $true
    }
    if ($PSCmdlet.ShouldProcess($DisplayName, "Add app role $roleValue")) {
        $null = Invoke-SoarGraphWrite -Method PATCH -Uri "v1.0/applications/$appObjectId" -JustCreated:$created -Body @{ appRoles = @($roles + $newRole) }
        $actions.Add("added app role $roleValue")
    }
}

# 4. Identifier URI.
$uri = $UseDefaultIdentifierUri ? "api://$appId" : $customUri
$uris = @($app['identifierUris'] | Where-Object { $_ })
if ($uri -notin $uris) {
    if ($PSCmdlet.ShouldProcess($DisplayName, "Add identifier URI $uri")) {
        try {
            $null = Invoke-SoarGraphWrite -Method PATCH -Uri "v1.0/applications/$appObjectId" -JustCreated:$created -Body @{ identifierUris = @($uris + $uri) }
        }
        catch {
            if (-not $UseDefaultIdentifierUri -and "$_" -match 'identifier.?uri|IdentifierUri|aka\.ms/identifier-uri') {
                throw "The tenant's app management policy refused $uri. Re-run with -UseDefaultIdentifierUri to use api://$appId. ($_)"
            }
            throw
        }
        $actions.Add("added identifier URI $uri")
    }
}

# 5. Service principal, role assignment required.
$sp = Get-SoarServicePrincipal -AppId $appId
if ($null -eq $sp) {
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Create service principal (appRoleAssignmentRequired = true)')) {
        $sp = Invoke-SoarGraphWrite -Method POST -Uri 'v1.0/servicePrincipals' -JustCreated:$created -Body @{ appId = $appId; appRoleAssignmentRequired = $true }
        $actions.Add('created service principal')
    }
}
elseif (-not $sp['appRoleAssignmentRequired']) {
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Set appRoleAssignmentRequired = true on the service principal')) {
        $null = Invoke-SoarGraphWrite -Method PATCH -Uri "v1.0/servicePrincipals/$($sp['id'])" -Body @{ appRoleAssignmentRequired = $true }
        $actions.Add('set appRoleAssignmentRequired')
    }
}

if ($actions.Count -eq 0) { $actions.Add('no change') }

$result = [pscustomobject]@{
    Client                    = $Client
    TenantId                  = $TenantId
    DisplayName               = $DisplayName
    ResponderAppClientId      = $appId
    ResponderAppObjectId      = $appObjectId
    ResponderAppIdUri         = $uri
    ResponderServicePrincipal = if ($sp) { $sp['id'] } else { $null }
    InvokeRoleId              = $roleId
    Actions                   = @($actions)
}

if (-not $AsJson) {
    Write-Host ''
    Write-Host "Add to clients/$Client/soar.config.json, under `"deployment`":"
    Write-Host "  `"responderAppClientId`": `"$appId`","
    Write-Host "  `"responderAppIdUri`": `"$uri`""
    Write-Host ''
    Write-Host "Next: Grant-AppRoles.ps1 -ResponderAppClientId $appId (gives the Logic App identity $roleValue)."
    return $result
}
return $result | ConvertTo-Json -Depth 4
