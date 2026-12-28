#Requires -Version 7.4
<#
.SYNOPSIS
    Creates the SOAR-Protected-Identities and SOAR-Approvers security groups if missing, and optionally adds members.
.DESCRIPTION
    DESIGN.md 9.2 and 18. Both groups are plain security groups: not mail-enabled, not role-assignable, assigned
    membership. Re-running is safe: an existing group is reused and existing members are skipped. Nothing is ever
    removed from a group.

    Outputs the object IDs for soar.config.json (protectedIdentities.groupId, approvals.approverGroupId).

    Members are given as user principal names or object IDs. Each is looked up first, so a typo fails the run
    before anything is added.

    Connect first, as a client admin (Groups Administrator or User Administrator, through PIM):
        Connect-MgGraph -TenantId <client tenant ID> -Scopes Group.ReadWrite.All,GroupMember.ReadWrite.All,User.Read.All
.PARAMETER TenantId
    Client tenant ID. The script refuses to run against any other tenant.
.PARAMETER ProtectedMembers
    Users (UPN or object ID) to add to SOAR-Protected-Identities: break-glass, MSP admin and service accounts.
.PARAMETER ApproverMembers
    Users (UPN or object ID) to add to SOAR-Approvers.
.PARAMETER ProtectedGroupName
    Default SOAR-Protected-Identities.
.PARAMETER ApproverGroupName
    Default SOAR-Approvers.
.PARAMETER AsJson
    Emit the result as JSON.
.EXAMPLE
    ./scripts/New-ProtectedGroups.ps1 -TenantId <guid> -ProtectedMembers breakglass01@<domain>,svc-soar-teams@<domain> -WhatIf
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $TenantId,

    [string[]] $ProtectedMembers = @(),

    [string[]] $ApproverMembers = @(),

    [ValidateNotNullOrEmpty()]
    [string] $ProtectedGroupName = 'SOAR-Protected-Identities',

    [ValidateNotNullOrEmpty()]
    [string] $ApproverGroupName = 'SOAR-Approvers',

    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$null = Assert-SoarGraphConnection -TenantId $TenantId -RequiredScopes 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'User.Read.All'

if ($ProtectedGroupName.Trim() -ieq $ApproverGroupName.Trim()) {
    throw 'ProtectedGroupName and ApproverGroupName must be different groups.'
}

$definitions = @(
    @{ Name = $ProtectedGroupName; ConfigKey = 'protectedIdentities.groupId'; Members = $ProtectedMembers
        Description = 'Sentinel SOAR kit: automation never acts on members (break-glass, MSP admin and service accounts). DESIGN.md 9.2.' }
    @{ Name = $ApproverGroupName; ConfigKey = 'approvals.approverGroupId'; Members = $ApproverMembers
        Description = 'Sentinel SOAR kit: members can approve response actions on Teams cards.' }
)

function Resolve-SoarUser {
    param([string] $Identity)
    $Identity = $Identity.Trim()
    if (-not $Identity -or $Identity -in '.', '..') {
        throw "Invalid user identity '$Identity'."
    }
    $escaped = [uri]::EscapeDataString($Identity)
    try {
        return Invoke-MgGraphRequest -Method GET -Uri "v1.0/users/$escaped`?`$select=id,userPrincipalName" -OutputType HashTable
    }
    catch {
        throw "User '$Identity' not found in tenant $TenantId. ($_)"
    }
}

function Get-MailNickname {
    param([string] $Name)
    $nick = ($Name -replace '[^A-Za-z0-9-]', '')
    if (-not $nick) { $nick = 'soar-group' }
    return $nick.Substring(0, [Math]::Min(64, $nick.Length))
}

# Resolve every member first so a typo stops the run before any change.
$resolved = @{}
foreach ($definition in $definitions) {
    $resolved[$definition.Name] = @($definition.Members | Where-Object { $_ } | ForEach-Object { Resolve-SoarUser $_ })
}

$output = [System.Collections.Generic.List[object]]::new()
foreach ($definition in $definitions) {
    $name = $definition.Name
    $actions = [System.Collections.Generic.List[string]]::new()
    $escapedName = $name.Replace("'", "''")
    $filter = [uri]::EscapeDataString("displayName eq '$escapedName'")
    $existing = @(Get-SoarGraphAll -Uri "v1.0/groups?`$filter=$filter&`$select=id,displayName,securityEnabled,mailEnabled,isAssignableToRole,groupTypes")
    if ($existing.Count -gt 1) {
        throw "Found $($existing.Count) groups named '$name'. Remove the duplicates first."
    }

    $group = $null
    $created = $false
    if ($existing.Count -eq 1) {
        $group = $existing[0]
        if (-not $group['securityEnabled'] -or $group['mailEnabled'] -or @($group['groupTypes']).Count -gt 0) {
            throw "Group '$name' ($($group['id'])) exists but isn't a plain security group. Fix or rename it; the kit relies on assigned security membership."
        }
        if ($group['isAssignableToRole']) {
            Write-Warning "Group '$name' is role-assignable. The design expects a normal security group; it still works."
        }
        $actions.Add('group exists')
    }
    elseif ($PSCmdlet.ShouldProcess($name, 'Create security group (not mail-enabled, not role-assignable)')) {
        $group = Invoke-SoarGraphWrite -Method POST -Uri 'v1.0/groups' -Body @{
            displayName        = $name
            description        = $definition.Description
            mailEnabled        = $false
            mailNickname       = Get-MailNickname $name
            securityEnabled    = $true
            isAssignableToRole = $false
            groupTypes         = @()
        }
        $created = $true
        $actions.Add('created group')
    }
    else {
        $actions.Add('would create group')
    }

    $members = $resolved[$name]
    if ($members.Count -gt 0) {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        # A group made just now has no members, and Graph may not find it yet.
        if ($group -and -not $created) {
            foreach ($memberId in @(Get-SoarGraphAll -Uri "v1.0/groups/$($group['id'])/members?`$select=id" | ForEach-Object { $_['id'] })) {
                if ($memberId) { $null = $seen.Add($memberId) }
            }
        }
        foreach ($user in $members) {
            if (-not $seen.Add($user['id'])) {
                $actions.Add("member exists: $($user['userPrincipalName'])")
                continue
            }
            if ($group -and $PSCmdlet.ShouldProcess($name, "Add member $($user['userPrincipalName'])")) {
                $null = Invoke-SoarGraphWrite -Method POST -Uri "v1.0/groups/$($group['id'])/members/`$ref" -JustCreated:$created -Body @{
                    '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($user['id'])"
                }
                $actions.Add("added member: $($user['userPrincipalName'])")
            }
            else {
                $actions.Add("would add member: $($user['userPrincipalName'])")
            }
        }
    }

    $output.Add([pscustomobject]@{
            Group     = $name
            ObjectId  = if ($group) { $group['id'] } else { $null }
            ConfigKey = $definition.ConfigKey
            Actions   = @($actions)
        })
}

if ($AsJson) { return ConvertTo-Json -InputObject @($output) -Depth 4 }

foreach ($item in $output | Where-Object ObjectId) {
    Write-Host "soar.config.json  $($item.ConfigKey) = `"$($item.ObjectId)`""
}
Write-Host 'Also exclude the break-glass accounts in Defender XDR attack disruption (DESIGN.md 9.2).'
return $output
