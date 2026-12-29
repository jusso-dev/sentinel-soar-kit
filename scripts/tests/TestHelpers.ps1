# Shared by scripts/tests/*.Tests.ps1. Dot-source in BeforeAll.
#
# Nothing here talks to a tenant. Invoke-MgGraphRequest is mocked onto Invoke-FakeGraph, an in-memory directory
# that records every write, and Invoke-SoarAzCli is mocked per test. If Microsoft.Graph.Authentication isn't
# installed, stub commands are defined so the mocks have something to replace; the stubs throw if ever reached.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test fakes; nothing real changes.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Stubs for absent modules and mock state cleanup.')]
param()

Set-StrictMode -Version Latest

$script:ScriptsRoot = Split-Path -Parent $PSScriptRoot
$script:RepoRoot = Split-Path -Parent $script:ScriptsRoot
$script:GraphAppId = '00000003-0000-0000-c000-000000000000'
$script:MdeAppId = 'fc780465-2017-40d4-a0c5-307022471b92'
$script:TenantId = '11111111-1111-1111-1111-111111111111'

if (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication) {
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
}
else {
    function global:Invoke-MgGraphRequest { throw 'Invoke-MgGraphRequest stub reached: a test is missing a mock.' }
    function global:Get-MgContext { throw 'Get-MgContext stub reached: a test is missing a mock.' }
    function global:Connect-MgGraph { throw 'Connect-MgGraph stub reached: a test is missing a mock.' }
}

. (Join-Path $script:ScriptsRoot 'SoarCommon.ps1')

function New-TestGuid { [guid]::NewGuid().ToString() }

function New-FakeAppRole {
    param([string] $Value, [string[]] $MemberTypes = @('Application'), [bool] $Enabled = $true)
    @{ id = (New-TestGuid); value = $Value; isEnabled = $Enabled; allowedMemberTypes = $MemberTypes; displayName = $Value }
}

function New-FakeDirectory {
    <#
        In-memory directory. Graph and WindowsDefenderATP service principals carry every role the permission map
        mentions plus a few unrelated ones, with random GUIDs so nothing can depend on real role IDs.
    #>
    param([int] $PageSize = 100)

    $map = Import-PowerShellDataFile -Path (Join-Path $script:ScriptsRoot 'SoarPermissionMap.psd1')
    $graphValues = [System.Collections.Generic.HashSet[string]]::new()
    $mdeValues = [System.Collections.Generic.HashSet[string]]::new()
    $collect = {
        param($entry)
        if ($entry -is [hashtable]) {
            if ($entry.ContainsKey('Graph')) { $entry.Graph | ForEach-Object { $null = $graphValues.Add($_) } }
            if ($entry.ContainsKey('WindowsDefenderATP')) { $entry.WindowsDefenderATP | ForEach-Object { $null = $mdeValues.Add($_) } }
        }
    }
    & $collect $map.Always
    $map.QuickWins.Values | ForEach-Object { & $collect $_ }
    $map.Conditional | ForEach-Object { & $collect $_ }
    $map.Actions.Values + $map.Sources.Values | ForEach-Object { & $collect $_ }
    & $collect $map.DeployIdentity
    'Directory.ReadWrite.All', 'Mail.ReadWrite', 'IdentityRiskyUser.Read.All' | ForEach-Object { $null = $graphValues.Add($_) }
    'Machine.ReadWrite.All', 'Alert.ReadWrite.All' | ForEach-Object { $null = $mdeValues.Add($_) }

    $graphRoles = @($graphValues | ForEach-Object { New-FakeAppRole $_ })
    # A delegated-only scope must never be picked as an app role.
    $graphRoles += New-FakeAppRole 'User.Read' -MemberTypes @('User')

    @{
        PageSize          = $PageSize
        ServicePrincipals = [System.Collections.Generic.List[hashtable]]@(
            @{ id = (New-TestGuid); appId = $script:GraphAppId; displayName = 'Microsoft Graph'; appRoles = $graphRoles; servicePrincipalType = 'Application' }
            @{ id = (New-TestGuid); appId = $script:MdeAppId; displayName = 'WindowsDefenderATP'; appRoles = @($mdeValues | ForEach-Object { New-FakeAppRole $_ }); servicePrincipalType = 'Application' }
        )
        Applications      = [System.Collections.Generic.List[hashtable]]::new()
        Assignments       = [System.Collections.Generic.List[hashtable]]::new()
        Groups            = [System.Collections.Generic.List[hashtable]]::new()
        Members           = @{}
        Users             = [System.Collections.Generic.List[hashtable]]::new()
        Writes            = [System.Collections.Generic.List[hashtable]]::new()
        Calls             = [System.Collections.Generic.List[string]]::new()
        FailIdentifierUri = $false
    }
}

function Add-FakeServicePrincipal {
    param([hashtable] $Directory, [string] $DisplayName, [string] $Type = 'ManagedIdentity', [string] $AppId = (New-TestGuid), [object[]] $AppRoles = @())
    $sp = @{ id = (New-TestGuid); appId = $AppId; displayName = $DisplayName; servicePrincipalType = $Type; appRoles = $AppRoles; appRoleAssignmentRequired = $false }
    $Directory.ServicePrincipals.Add($sp)
    return $sp
}

function Add-FakeAssignment {
    param([hashtable] $Directory, [string] $PrincipalId, [string] $ResourceAppId, [string] $Value)
    $resource = $Directory.ServicePrincipals | Where-Object { $_.appId -eq $ResourceAppId } | Select-Object -First 1
    $role = $resource.appRoles | Where-Object { $_.value -ceq $Value } | Select-Object -First 1
    if (-not $role) { throw "Fake directory: no role $Value on $ResourceAppId" }
    $Directory.Assignments.Add(@{ id = (New-TestGuid); principalId = $PrincipalId; resourceId = $resource.id; appRoleId = $role.id })
}

function Get-FakeAssignedValue {
    param([hashtable] $Directory, [string] $PrincipalId, [string] $ResourceAppId)
    $resource = $Directory.ServicePrincipals | Where-Object { $_.appId -eq $ResourceAppId } | Select-Object -First 1
    @($Directory.Assignments | Where-Object { $_.principalId -eq $PrincipalId -and $_.resourceId -eq $resource.id } | ForEach-Object {
            $id = $_.appRoleId
            ($resource.appRoles | Where-Object { $_.id -eq $id }).value
        } | Sort-Object)
}

function Copy-Plain {
    param($Value)
    if ($null -eq $Value) { return $null }
    return ($Value | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable)
}

function Get-FakePage {
    param([hashtable] $Directory, [object[]] $Items, [string] $Uri)
    $skip = 0
    if ($Uri -match '[?&]\$skiptoken=(\d+)') { $skip = [int]$Matches[1] }
    $page = @($Items | Select-Object -Skip $skip -First $Directory.PageSize | ForEach-Object { Copy-Plain $_ })
    $result = @{ value = $page }
    if ($skip + $Directory.PageSize -lt $Items.Count) {
        $base = $Uri -replace '[?&]\$skiptoken=\d+', ''
        $sep = $base.Contains('?') ? '&' : '?'
        $result['@odata.nextLink'] = "$base$sep`$skiptoken=$($skip + $Directory.PageSize)"
    }
    return $result
}

function Invoke-FakeGraph {
    param([hashtable] $Directory, [string] $Method, [string] $Uri, $Body)

    $Directory.Calls.Add("$Method $Uri")
    $data = if ($Body) { $Body | ConvertFrom-Json -AsHashtable } else { $null }
    if ($Method -ne 'GET') { $Directory.Writes.Add(@{ Method = $Method; Uri = $Uri; Body = $data }) }
    $path = ($Uri -replace '^https://graph\.microsoft\.com/', '') -replace '^v1\.0/', ''

    switch -Regex ($path) {
        "^servicePrincipals\?\`$filter=appId eq '([^']+)'" {
            $appId = $Matches[1]
            return Get-FakePage -Directory $Directory -Uri $Uri -Items @($Directory.ServicePrincipals | Where-Object { $_.appId -eq $appId })
        }
        '^servicePrincipals/([^/?]+)/appRoleAssignments' {
            $id = $Matches[1]
            return Get-FakePage -Directory $Directory -Uri $Uri -Items @($Directory.Assignments | Where-Object { $_.principalId -eq $id })
        }
        '^servicePrincipals/([^/?]+)/appRoleAssignedTo$' {
            $resourceId = $Matches[1]
            if ($data.resourceId -ne $resourceId) { throw 'Fake Graph: resourceId in body must match the URL.' }
            $dup = @($Directory.Assignments | Where-Object { $_.principalId -eq $data.principalId -and $_.resourceId -eq $resourceId -and $_.appRoleId -eq $data.appRoleId })
            if ($dup.Count -gt 0) { throw 'Fake Graph 400: Permission being assigned already exists on the object.' }
            $assignment = @{ id = (New-TestGuid); principalId = $data.principalId; resourceId = $resourceId; appRoleId = $data.appRoleId }
            $Directory.Assignments.Add($assignment)
            return Copy-Plain $assignment
        }
        '^servicePrincipals/([^/?]+)(\?.*)?$' {
            $id = $Matches[1]
            $sp = $Directory.ServicePrincipals | Where-Object { $_.id -eq $id } | Select-Object -First 1
            if (-not $sp) { throw "Fake Graph 404: servicePrincipal $id" }
            if ($Method -eq 'PATCH') { foreach ($k in $data.Keys) { $sp[$k] = $data[$k] }; return $null }
            return Copy-Plain $sp
        }
        '^servicePrincipals$' {
            $app = $Directory.Applications | Where-Object { $_.appId -eq $data.appId } | Select-Object -First 1
            $sp = @{ id = (New-TestGuid); appId = $data.appId; displayName = $app.displayName; appRoles = $app.appRoles
                appRoleAssignmentRequired = [bool]$data.appRoleAssignmentRequired; servicePrincipalType = 'Application' }
            $Directory.ServicePrincipals.Add($sp)
            return Copy-Plain $sp
        }
        '^applications\?\$filter=([^&]+)' {
            $filter = [uri]::UnescapeDataString($Matches[1])
            if ($filter -notmatch "^displayName eq '((?:[^']|'')+)'$") { throw "Fake Graph: unsupported applications filter $filter" }
            $name = $Matches[1].Replace("''", "'")
            return Get-FakePage -Directory $Directory -Uri $Uri -Items @($Directory.Applications | Where-Object { $_.displayName -eq $name })
        }
        '^applications/([^/?]+)$' {
            $id = $Matches[1]
            $app = $Directory.Applications | Where-Object { $_.id -eq $id } | Select-Object -First 1
            if ($data.ContainsKey('identifierUris') -and $Directory.FailIdentifierUri -and @($data.identifierUris | Where-Object { $_ -notmatch '^api://[0-9a-f-]{36}$' }).Count -gt 0) {
                throw 'Fake Graph 400: Failed to add identifier URI. See https://aka.ms/identifier-uri-addition-error'
            }
            foreach ($k in $data.Keys) { $app[$k] = $data[$k] }
            # Keep the service principal's copy of the roles in step, as Entra does.
            $sp = $Directory.ServicePrincipals | Where-Object { $_.appId -eq $app.appId } | Select-Object -First 1
            if ($sp) { $sp.appRoles = $app.appRoles }
            return $null
        }
        '^applications$' {
            $app = @{ id = (New-TestGuid); appId = (New-TestGuid); displayName = $data.displayName; signInAudience = $data.signInAudience
                identifierUris = @(); appRoles = @(); api = $data.api }
            $Directory.Applications.Add($app)
            return Copy-Plain $app
        }
        '^groups\?\$filter=([^&]+)' {
            $filter = [uri]::UnescapeDataString($Matches[1])
            if ($filter -notmatch "^displayName eq '((?:[^']|'')+)'$") { throw "Fake Graph: unsupported groups filter $filter" }
            $name = $Matches[1].Replace("''", "'")
            return Get-FakePage -Directory $Directory -Uri $Uri -Items @($Directory.Groups | Where-Object { $_.displayName -eq $name })
        }
        '^groups/([^/?]+)/members/\$ref$' {
            $groupId = $Matches[1]
            $memberId = ($data['@odata.id'] -split '/')[-1]
            if ($memberId -in $Directory.Members[$groupId]) { throw 'Fake Graph 400: One or more added object references already exist.' }
            $Directory.Members[$groupId] += $memberId
            return $null
        }
        '^groups/([^/?]+)/members' {
            $groupId = $Matches[1]
            return Get-FakePage -Directory $Directory -Uri $Uri -Items @($Directory.Members[$groupId] | ForEach-Object { @{ id = $_ } })
        }
        '^groups$' {
            $group = @{ id = (New-TestGuid); displayName = $data.displayName; securityEnabled = $data.securityEnabled; mailEnabled = $data.mailEnabled
                isAssignableToRole = $data.isAssignableToRole; groupTypes = @($data.groupTypes) }
            $Directory.Groups.Add($group)
            $Directory.Members[$group.id] = @()
            return Copy-Plain $group
        }
        '^users/([^/?]+)' {
            $key = [uri]::UnescapeDataString($Matches[1])
            $user = $Directory.Users | Where-Object { $_.id -eq $key -or $_.userPrincipalName -eq $key } | Select-Object -First 1
            if (-not $user) { throw "Fake Graph 404: user $key" }
            return Copy-Plain $user
        }
        default { throw "Fake Graph: unhandled $Method $Uri" }
    }
}

function New-TestConfig {
    <#
        Writes a soar.config.json to TestDrive with the given quick wins (others false) and returns its path.
    #>
    param(
        [string[]] $QuickWins = @(),
        [hashtable] $Extra = @{},
        [string] $Name = 'soar.config.json'
    )
    $all = 'phishing', 'enrichmentComment', 'severityNotify', 'deviceMalware', 'riskySignIn', 'inboxRules',
    'breakGlassPage', 'privilegedRoleOutsidePim', 'riskyOAuthConsent', 'noiseReduction', 'weeklyReport'
    $toggles = [ordered]@{}
    foreach ($q in $all) { $toggles[$q] = $q -in $QuickWins }
    foreach ($q in $QuickWins | Where-Object { $_ -notin $all }) { $toggles[$q] = $true }
    $config = [ordered]@{
        '$schema'           = '../../schemas/soar.config.schema.json'
        client              = 'testclient'
        tenantId            = $script:TenantId
        mode                = 'DryRun'
        protectedIdentities = @{ groupId = '22222222-2222-2222-2222-222222222222' }
        approvals           = @{ approverGroupId = '33333333-3333-3333-3333-333333333333' }
        quickWins           = $toggles
        network             = @{ tier = 'standard'; addressSpace = '10.250.0.0/24' }
    }
    foreach ($k in $Extra.Keys) { $config[$k] = $Extra[$k] }
    $path = Join-Path $TestDrive $Name
    $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path
    return $path
}

function New-FakeContext {
    # Literal default: this runs inside mocks, where $script: is the script under test, not this file.
    param([string] $TenantId = '11111111-1111-1111-1111-111111111111', [string[]] $Scopes = @('AppRoleAssignment.ReadWrite.All', 'Application.Read.All', 'Application.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'User.Read.All'))
    [pscustomobject]@{ TenantId = $TenantId; Scopes = $Scopes; AuthType = 'Delegated'; Account = 'admin@contoso.example' }
}

# Mock bodies run with $script: pointing at the script under test (same session state), so mock state lives in
# globals named $SoarTest*. Call from AfterAll.
function Remove-SoarTestGlobal {
    Get-Variable -Scope Global -Name 'SoarTest*' -ErrorAction SilentlyContinue | Remove-Variable -Scope Global -Force
}

function New-ReleasedRepo {
    # A git repo with two releases of the kit in it. v2.0.0 has a config section, onCall, and a parameter, handlesIncidents,
    # that v1.0.0 doesn't know.
    param([string] $Path, [System.Collections.IDictionary] $Config, [System.Collections.IDictionary] $Versions)

    $null = New-Item -ItemType Directory -Force (Join-Path $Path 'infra'), (Join-Path $Path 'schemas'), (Join-Path $Path 'clients/_template'), (Join-Path $Path "clients/$($Config.client)")
    Copy-Item (Join-Path $script:RepoRoot 'schemas/*.schema.json') (Join-Path $Path 'schemas')
    $bicep = @(Get-Content (Join-Path $script:RepoRoot 'infra/main.bicep'))
    $git = { git -C $Path -c user.name=t -c user.email=t@acme.example -c commit.gpgsign=false -c core.hooksPath=/dev/null @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw "git $args" } }
    & $git init --quiet
    foreach ($release in 'v1.0.0', 'v2.0.0') {
        $old = $release -eq 'v1.0.0'
        $schema = Get-Content (Join-Path $script:RepoRoot 'schemas/soar.config.schema.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($old) { $schema.properties.Remove('onCall') }
        $schema | ConvertTo-Json -Depth 40 | Set-Content (Join-Path $Path 'schemas/soar.config.schema.json')
        $bicep | Where-Object { -not $old -or $_ -notmatch '^param handlesIncidents\b' } | Set-Content (Join-Path $Path 'infra/main.bicep')
        foreach ($name in 'params.pilot.bicepparam', 'params.prod.bicepparam') {
            Get-Content (Join-Path $script:RepoRoot "clients/_template/$name") | Where-Object { -not $old -or $_ -notmatch '^param handlesIncidents\b' } | Set-Content (Join-Path $Path "clients/_template/$name")
        }
        & $git add --all
        & $git commit --quiet --message $release
        & $git tag $release
    }
    $client = Join-Path $Path "clients/$($Config.client)"
    $Config | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $client 'soar.config.json')
    $environments = [ordered]@{}
    foreach ($name in $Versions.Keys) {
        $environments[$name] = [ordered]@{ version = $Versions[$name]; since = '2026-12-01' }
        git -C $Path show "$($Versions[$name]):clients/_template/params.$name.bicepparam" | Set-Content (Join-Path $client "params.$name.bicepparam")
    }
    [ordered]@{ updates = [ordered]@{ automatic = $false }; environments = $environments } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $client 'release.json')
}
