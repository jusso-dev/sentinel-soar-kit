#Requires -Version 7.4
<#
.SYNOPSIS
    Shared helpers for the scripts in this folder. Dot-source it; it isn't run on its own.
.DESCRIPTION
    Every Graph call goes through Invoke-MgGraphRequest and every Azure CLI call goes through Invoke-SoarAzCli,
    so Pester tests mock exactly two commands and nothing ever reaches a real tenant during tests.
#>

Set-StrictMode -Version Latest

# Graph and WindowsDefenderATP first-party application IDs (stable across tenants).
$script:SoarClientNamePattern = '^[a-z0-9][a-z0-9-]{1,30}$'
$script:SoarGuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Assert-SoarGraphConnection {
    <#
    .SYNOPSIS
        Fails unless Connect-MgGraph has already been run, optionally against a specific tenant.
    .DESCRIPTION
        The scripts never sign in themselves. The operator signs in (through PIM where needed) with the scopes the
        script's help lists, so the script can't silently use a cached session for the wrong tenant.
    #>
    [CmdletBinding()]
    param(
        [string] $TenantId,
        [string[]] $RequiredScopes = @()
    )

    $context = Get-MgContext
    if ($null -eq $context) {
        $hint = if ($RequiredScopes.Count -gt 0) { " -Scopes $($RequiredScopes -join ',')" } else { '' }
        throw "Not connected to Microsoft Graph. Run: Connect-MgGraph -TenantId <client tenant ID>$hint"
    }

    if ($TenantId -and $context.TenantId -ne $TenantId) {
        throw "Connected to tenant $($context.TenantId), expected $TenantId. Disconnect-MgGraph and sign in to the right tenant."
    }

    $granted = @($context.Scopes)
    # Being allowed to change something includes reading it.
    $missing = @($RequiredScopes | Where-Object { $_ -notin $granted -and ($_ -replace '\.Read\.', '.ReadWrite.') -notin $granted })
    if ($context.AuthType -eq 'Delegated' -and $missing.Count -gt 0) {
        Write-Warning "The Graph session lacks scope(s) $($missing -join ', '). Calls may fail with 403."
    }

    return $context
}

function Get-SoarGraphAll {
    <#
    .SYNOPSIS
        GETs a Graph collection and follows @odata.nextLink. Emits each item as a hashtable.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Uri)

    $next = $Uri
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $pages = 0
    $maxPages = 200
    while ($next) {
        $pages++
        if ($pages -gt $maxPages) {
            throw "Graph paging exceeded $maxPages pages."
        }
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType HashTable
        # A page that can't be read isn't the end of the list. The drift check would call a short list complete.
        if ($page -isnot [System.Collections.IDictionary] -or -not $page.ContainsKey('value')) {
            throw "Graph returned a page without a value list for $(($Uri -split '\?')[0])."
        }
        foreach ($item in @($page['value'])) { $item }
        $next = $page['@odata.nextLink']
        if ($next) {
            $nextText = [string]$next
            [uri]$parsed = $null
            if ([uri]::TryCreate($nextText, [System.UriKind]::Absolute, [ref]$parsed)) {
                if ($parsed.Scheme -ne 'https' -or -not $parsed.IsDefaultPort -or $parsed.UserInfo -or $parsed.Host -notmatch '^(graph\.microsoft\.(com|us|de)|dod-graph\.microsoft\.us|microsoftgraph\.chinacloudapi\.cn)$') {
                    throw 'Refusing Graph @odata.nextLink outside Microsoft Graph.'
                }
            }
            elseif ($nextText -notmatch '^(v1\.0|beta)/' -or $nextText -match '(^|/)\.\.(/|$)') {
                throw 'Refusing unexpected relative Graph @odata.nextLink.'
            }
            if (-not $visited.Add($nextText)) {
                throw 'Refusing repeated Graph @odata.nextLink.'
            }
            $next = $nextText
        }
    }
}

function Invoke-SoarGraphWrite {
    <#
    .SYNOPSIS
        POST, PATCH or DELETE against Graph with a JSON body. Callers check ShouldProcess first.
    .DESCRIPTION
        Entra copies a new object to its other servers over the next seconds, sometimes minutes, and until then a write that
        needs it can fail as if it didn't exist. Pass -JustCreated for a write to something this run created: that failure is
        tried again for about two minutes. Any other failure is thrown straight away.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('POST', 'PATCH', 'DELETE')] [string] $Method,
        [Parameter(Mandatory)] [string] $Uri,
        [object] $Body,
        [switch] $JustCreated
    )

    $request = @{ Method = $Method; Uri = $Uri; OutputType = 'HashTable' }
    if ($null -ne $Body) {
        $request.Body = ConvertTo-Json -InputObject $Body -Depth 20 -Compress
        $request.ContentType = 'application/json'
    }
    # Nothing was written when Graph says the object isn't there, so trying again can't do it twice.
    $notThereYet = 'ResourceNotFound|NoBackingApplicationObject|does not exist or one of its queried|objects being referenced (don.t|do not) exist|does not reference a valid application object'
    $wait = 2
    while ($true) {
        try { return Invoke-MgGraphRequest @request }
        catch {
            if (-not $JustCreated -or $wait -gt 64 -or "$_ $($_.ErrorDetails)" -notmatch $notThereYet) { throw }
            Write-Verbose "Entra doesn't know the new object everywhere yet. Trying again in $wait seconds."
            Start-Sleep -Seconds $wait
            $wait *= 2
        }
    }
}

function Get-SoarServicePrincipal {
    <#
    .SYNOPSIS
        Returns the service principal for an application ID, or $null when the tenant has none.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $AppId)

    if ($AppId -notmatch $script:SoarGuidPattern) { throw "Not an application ID: $AppId" }
    $found = @(Get-SoarGraphAll -Uri "v1.0/servicePrincipals?`$filter=appId eq '$AppId'&`$select=id,appId,displayName,appRoles,appRoleAssignmentRequired")
    if ($found.Count -gt 1) { throw "More than one service principal has appId $AppId." }
    if ($found.Count -eq 0) { return $null }
    return $found[0]
}

function Get-SoarAppRoleAssignment {
    <#
    .SYNOPSIS
        Lists the app role assignments held by a service principal (managed identities included).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $PrincipalId)

    if ($PrincipalId -notmatch $script:SoarGuidPattern) { throw "Not an object ID: $PrincipalId" }
    Get-SoarGraphAll -Uri "v1.0/servicePrincipals/$PrincipalId/appRoleAssignments"
}

function Resolve-SoarAppRoleId {
    <#
    .SYNOPSIS
        Finds an application-type app role on a resource service principal by its value. Never hard-code role GUIDs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $ResourceServicePrincipal,
        [Parameter(Mandatory)] [string] $Value
    )

    $role = @($ResourceServicePrincipal['appRoles'] | Where-Object {
            $_['value'] -ceq $Value -and $_['isEnabled'] -and ('Application' -in @($_['allowedMemberTypes']))
        })
    if ($role.Count -ne 1) {
        throw "App role '$Value' isn't an enabled application role on $($ResourceServicePrincipal['displayName']) ($($ResourceServicePrincipal['appId']))."
    }
    return $role[0]['id']
}

function Get-SoarPrincipal {
    <#
    .SYNOPSIS
        Reads a service principal by object ID. Throws when it doesn't exist.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ObjectId, [Parameter(Mandatory)] [string] $Label)

    if ($ObjectId -notmatch $script:SoarGuidPattern) { throw "$Label is not an object ID: $ObjectId" }
    try {
        return Invoke-MgGraphRequest -Method GET -Uri "v1.0/servicePrincipals/$ObjectId`?`$select=id,appId,displayName,servicePrincipalType" -OutputType HashTable
    }
    catch {
        throw "$Label $ObjectId isn't a service principal in this tenant. Pass the managed identity's principal (object) ID, not its client ID. ($_)"
    }
}

function Get-SoarAppRoleState {
    <#
    .SYNOPSIS
        Compares required app role assignments with what each principal actually holds.
    .DESCRIPTION
        Shared by Grant-AppRoles.ps1 (to decide what to grant) and Test-AppRoles.ps1 (to report drift), so both
        always agree. Read-only.

        Requirements: objects with PrincipalId, Principal (label), ResourceAppId, Resource (label), Value, Reasons.
        ExtraScope:   principalId -> resource app IDs in which any assignment that isn't required is reported as Extra.
        Supersedes:   value -> broader value that satisfies it.

        Emits one object per requirement (State Present, Missing or Unresolvable) and one per extra assignment
        (State Extra).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Requirements,
        [hashtable] $ExtraScope = @{},
        [hashtable] $Supersedes = @{},
        [hashtable] $ResourceLabels = @{},
        [hashtable] $PrincipalLabels = @{}
    )

    $spByAppId = @{}
    $assignmentsByPrincipal = @{}

    $getSp = {
        param($appId)
        if (-not $spByAppId.ContainsKey($appId)) { $spByAppId[$appId] = Get-SoarServicePrincipal -AppId $appId }
        $spByAppId[$appId]
    }
    $getAssignments = {
        param($principalId)
        if (-not $assignmentsByPrincipal.ContainsKey($principalId)) {
            $assignmentsByPrincipal[$principalId] = @(Get-SoarAppRoleAssignment -PrincipalId $principalId)
        }
        $assignmentsByPrincipal[$principalId]
    }
    $findRole = {
        param($sp, $value)
        @($sp['appRoles'] | Where-Object {
                $_ -and $_['value'] -ceq $value -and $_['isEnabled'] -and ('Application' -in @($_['allowedMemberTypes']))
            }) | Select-Object -First 1
    }

    # principalId|resourceId|appRoleId of every assignment that satisfies a requirement.
    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($req in $Requirements) {
        $state = [ordered]@{
            Principal     = $req.Principal
            PrincipalId   = $req.PrincipalId
            Resource      = $req.Resource
            ResourceAppId = $req.ResourceAppId
            ResourceId    = $null
            Value         = $req.Value
            AppRoleId     = $null
            State         = 'Missing'
            SatisfiedBy   = $null
            Reasons       = @($req.Reasons)
            Detail        = $null
        }

        $sp = & $getSp $req.ResourceAppId
        if ($null -eq $sp) {
            $state.State = 'Unresolvable'
            $state.Detail = "No service principal for $($req.Resource) ($($req.ResourceAppId)) in this tenant."
            [pscustomobject]$state
            continue
        }
        $state.ResourceId = $sp['id']

        $role = & $findRole $sp $req.Value
        if ($null -eq $role) {
            $state.State = 'Unresolvable'
            $state.Detail = "$($req.Resource) has no enabled application role '$($req.Value)'."
            [pscustomobject]$state
            continue
        }
        $state.AppRoleId = $role['id']

        $held = & $getAssignments $req.PrincipalId
        $match = @($held | Where-Object { $_['resourceId'] -eq $sp['id'] -and $_['appRoleId'] -eq $role['id'] })
        if ($match.Count -gt 0) {
            $state.State = 'Present'
            $null = $used.Add("$($req.PrincipalId)|$($sp['id'])|$($role['id'])")
        }
        elseif ($Supersedes.ContainsKey($req.Value)) {
            $broader = & $findRole $sp $Supersedes[$req.Value]
            if ($broader -and @($held | Where-Object { $_['resourceId'] -eq $sp['id'] -and $_['appRoleId'] -eq $broader['id'] }).Count -gt 0) {
                $state.State = 'Present'
                $state.SatisfiedBy = $Supersedes[$req.Value]
                $null = $used.Add("$($req.PrincipalId)|$($sp['id'])|$($broader['id'])")
            }
        }
        [pscustomobject]$state
    }

    foreach ($principalId in $ExtraScope.Keys) {
        $held = & $getAssignments $principalId
        foreach ($appId in @($ExtraScope[$principalId])) {
            $sp = & $getSp $appId
            if ($null -eq $sp) { continue }
            foreach ($assignment in @($held | Where-Object { $_['resourceId'] -eq $sp['id'] })) {
                if ($used.Contains("$principalId|$($sp['id'])|$($assignment['appRoleId'])")) { continue }
                $role = @($sp['appRoles'] | Where-Object { $_ -and $_['id'] -eq $assignment['appRoleId'] }) | Select-Object -First 1
                [pscustomobject][ordered]@{
                    Principal     = $PrincipalLabels[$principalId] ?? $principalId
                    PrincipalId   = $principalId
                    Resource      = $ResourceLabels[$appId] ?? $sp['displayName']
                    ResourceAppId = $appId
                    ResourceId    = $sp['id']
                    Value         = if ($role) { $role['value'] } else { "(role $($assignment['appRoleId']))" }
                    AppRoleId     = $assignment['appRoleId']
                    State         = 'Extra'
                    SatisfiedBy   = $null
                    Reasons       = @()
                    Detail        = 'Granted but not needed by the enabled quick wins.'
                }
            }
        }
    }
}

function Get-SoarRequiredAssignment {
    <#
    .SYNOPSIS
        Builds the requirement list Get-SoarAppRoleState takes, from a client config and the principals.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ConfigPath,
        [Parameter(Mandatory)] [string] $ResponderPrincipalId,
        [string] $LogicAppPrincipalId,
        [string] $ResponderAppClientId,
        [string] $DeployPrincipalId,
        [switch] $DeploySmokeTest
    )

    $map = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'SoarPermissionMap.psd1')
    $roles = & (Join-Path $PSScriptRoot 'Get-PermissionMap.ps1') -ConfigPath $ConfigPath

    foreach ($role in $roles) {
        [pscustomobject]@{
            Principal     = 'id-soar-responder'
            PrincipalId   = $ResponderPrincipalId
            Resource      = $role.Resource
            ResourceAppId = $role.AppId
            Value         = $role.Value
            Reasons       = $role.Reasons
        }
    }

    if ($LogicAppPrincipalId -and $ResponderAppClientId) {
        [pscustomobject]@{
            Principal     = 'la-soar'
            PrincipalId   = $LogicAppPrincipalId
            Resource      = 'ResponderApp'
            ResourceAppId = $ResponderAppClientId
            Value         = $map.ResponderApp.InvokeRole
            Reasons       = @('callers')
        }
    }

    if ($DeployPrincipalId) {
        foreach ($value in $map.DeployIdentity.Graph) {
            [pscustomobject]@{
                Principal     = 'gh-deploy'
                PrincipalId   = $DeployPrincipalId
                Resource      = 'Graph'
                ResourceAppId = $map.Resources.Graph.AppId
                Value         = $value
                Reasons       = @('deploy: Test-AppRoles.ps1')
            }
        }
        if ($DeploySmokeTest -and $ResponderAppClientId) {
            foreach ($value in $map.DeployIdentity.ResponderApp) {
                [pscustomobject]@{
                    Principal     = 'gh-deploy'
                    PrincipalId   = $DeployPrincipalId
                    Resource      = 'ResponderApp'
                    ResourceAppId = $ResponderAppClientId
                    Value         = $value
                    Reasons       = @('deploy: smoke test')
                }
            }
        }
    }
}

function Invoke-SoarAzCli {
    <#
    .SYNOPSIS
        Runs the Azure CLI and returns parsed JSON (or nothing for -o none). Throws on a non-zero exit code.
    .DESCRIPTION
        The only place the scripts call `az`, so tests mock this one function. Arguments are passed as an array,
        never through a shell, and are not logged because some carry resource IDs the operator may not want echoed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]] $Arguments,
        [switch] $Raw
    )

    # Local Continue: a caller's 'Stop' (or PSNativeCommandUseErrorActionPreference) must not turn az's stderr or
    # exit code into a bare terminating error before we can attach the az message below.
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & az @Arguments --only-show-errors 2>&1
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $message = ($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }) -join "`n"
        throw "az $($Arguments[0..([Math]::Min(2, $Arguments.Count - 1))] -join ' ') failed ($exitCode): $message"
    }

    $text = ($output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n"
    if ($Raw) { return $text }
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    return $text | ConvertFrom-Json -AsHashtable
}

function Read-SoarJson {
    <#
    .SYNOPSIS
        Reads a JSON file as an ordered hashtable, keeping date-like strings as text.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    $options = @{ AsHashtable = $true }
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $options.DateKind = 'String' }
    return Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json @options
}

function Write-SoarJson {
    <#
    .SYNOPSIS
        Writes a JSON file the way the repo formats them (2 spaces, final newline), so a change is a small diff.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [System.Collections.IDictionary] $Value)

    $json = (ConvertTo-Json -InputObject $Value -Depth 30).Replace("`r`n", "`n")
    [System.IO.File]::WriteAllText((Join-Path (Resolve-Path -LiteralPath (Split-Path -Parent $Path)) (Split-Path -Leaf $Path)), $json + "`n")
}

function Get-SoarReleaseFile {
    <#
    .SYNOPSIS
        A file as it was in one release of the kit. Nothing when that release's tag or the file isn't in this checkout.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Root, [AllowNull()] [AllowEmptyString()] [string] $Release, [Parameter(Mandatory)] [string] $Path)

    if ($Release -notmatch '^v\d+\.\d+\.\d+$' -or -not (Test-Path -LiteralPath (Join-Path $Root '.git'))) { return }
    # Not finding it is an answer, also for a caller that stops at any failing command.
    $PSNativeCommandUseErrorActionPreference = $false
    $lines = git -C $Root show "refs/tags/${Release}:$Path" 2>$null
    if ($LASTEXITCODE -eq 0) { return ($lines -join "`n") + "`n" }
}

function Find-SoarNewerDeployment {
    <#
    .SYNOPSIS
        The first deployment, of those Get-DeploymentState.ps1 lists, whose commit comes after this one. Nothing when none does.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Root, [Parameter(Mandatory)] [string] $Commit, [AllowEmptyCollection()] [AllowNull()] [object[]] $Deployments)

    $PSNativeCommandUseErrorActionPreference = $false
    $seen = @{}
    foreach ($deployment in $Deployments | Where-Object { $_ }) {
        $sha = [string]$deployment.sha
        if ($sha -notmatch '^[0-9a-f]{40}$' -or $sha -eq $Commit -or $seen.Contains($sha)) { continue }
        $seen[$sha] = $true
        # Fails too for a commit that isn't in the history any more, which says nothing about the order.
        git -C $Root merge-base --is-ancestor $Commit $sha 2>$null
        if ($LASTEXITCODE -eq 0) { return $deployment }
    }
}

function ConvertTo-SoarVersion {
    <#
    .SYNOPSIS
        Parses a release tag (v1.2.3). Returns $null for anything else, including pre-release tags.
    #>
    [CmdletBinding()]
    [OutputType([version])]
    param([AllowEmptyString()] [AllowNull()] [string] $Tag)

    if ($Tag -match '^v(\d+)\.(\d+)\.(\d+)$') { return [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) }
    return $null
}

function Get-SoarSchemaProblem {
    <#
    .SYNOPSIS
        Checks JSON text against a schema. Returns nothing when it's valid, and always at least one line when it isn't.
    .DESCRIPTION
        Test-Json can answer $false without writing an error: PowerShell 7.6 does for a wrong value or an unknown name
        inside a nested object. So the answer has to come from its result, never from whether there were errors.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Json,
        [Parameter(Mandatory)] [string] $SchemaPath
    )

    $errors = $null
    if (Test-Json -Json $Json -SchemaFile $SchemaPath -ErrorVariable errors -ErrorAction SilentlyContinue) { return }
    $lines = @($errors | ForEach-Object { "$_" } | Where-Object { $_ })
    if ($lines.Count -gt 0) {
        foreach ($line in $lines) { $line }
        return
    }
    return "It doesn't match schemas/$(Split-Path -Leaf $SchemaPath): a name isn't one the schema knows, or a value isn't allowed. An editor that reads `$schema, such as VS Code, marks the line."
}
