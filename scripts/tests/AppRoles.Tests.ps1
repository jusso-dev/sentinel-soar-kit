[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

# Grant-AppRoles.ps1 and Test-AppRoles.ps1 share the permission map and Get-SoarAppRoleState, so they're tested
# together against one fake directory.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Grant = Join-Path $script:ScriptsRoot 'Grant-AppRoles.ps1'
    $script:Test = Join-Path $script:ScriptsRoot 'Test-AppRoles.ps1'
    $script:Always = @('GroupMember.Read.All', 'RoleManagement.Read.Directory', 'ThreatHunting.Read.All', 'User.Read.All')
}

Describe 'Grant-AppRoles' {
    BeforeEach {
        $global:SoarTestDir = New-FakeDirectory -PageSize 3
        $script:Responder = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'id-soar-responder'
        $script:LogicApp = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'la-soar'
        $script:InvokeRole = New-FakeAppRole 'Responder.Invoke'
        $script:ResponderApp = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'soar-responder-testclient' -Type 'Application' -AppRoles @($script:InvokeRole)
        $script:Deploy = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'gh-deploy-testclient' -Type 'Application'

        Mock Get-MgContext { New-FakeContext }
        Mock Invoke-MgGraphRequest { Invoke-FakeGraph -Directory $global:SoarTestDir -Method $Method -Uri $Uri -Body $Body }

        $script:P = @{
            ResponderPrincipalId = $script:Responder.id
            LogicAppPrincipalId  = $script:LogicApp.id
            ResponderAppClientId = $script:ResponderApp.appId
            Confirm              = $false
        }
    }

    It 'grants only the roles the enabled quick wins need' {
        $config = New-TestConfig -QuickWins 'inboxRules'
        $null = & $script:Grant -ConfigPath $config @script:P

        Get-FakeAssignedValue $global:SoarTestDir $script:Responder.id $script:GraphAppId |
            Should -Be @(($script:Always + 'MailboxSettings.ReadWrite') | Sort-Object)
        Get-FakeAssignedValue $global:SoarTestDir $script:Responder.id $script:MdeAppId | Should -Be @('Ti.ReadWrite.All')
    }

    It 'grants no Defender machine roles when deviceMalware and enrichmentComment are off' {
        $null = & $script:Grant -ConfigPath (New-TestConfig -QuickWins 'phishing') @script:P
        Get-FakeAssignedValue $global:SoarTestDir $script:Responder.id $script:MdeAppId | Should -Be @('Ti.ReadWrite.All')
        Get-FakeAssignedValue $global:SoarTestDir $script:Responder.id $script:GraphAppId | Should -Not -Contain 'MailboxSettings.ReadWrite'
    }

    It 'grants Responder.Invoke on the responder app to the Logic App identity only' {
        $null = & $script:Grant -ConfigPath (New-TestConfig) @script:P
        $la = @($global:SoarTestDir.Assignments | Where-Object principalId -EQ $script:LogicApp.id)
        $la.Count | Should -Be 1
        $la[0].resourceId | Should -Be $script:ResponderApp.id
        $la[0].appRoleId | Should -Be $script:InvokeRole.id
    }

    It 'posts to the resource service principal with role IDs resolved from the tenant, not hard-coded' {
        $null = & $script:Grant -ConfigPath (New-TestConfig -QuickWins 'inboxRules') @script:P
        $graphSp = $global:SoarTestDir.ServicePrincipals | Where-Object appId -EQ $script:GraphAppId
        $mailRole = $graphSp.appRoles | Where-Object value -EQ 'MailboxSettings.ReadWrite'
        $write = $global:SoarTestDir.Writes | Where-Object { $_.Body.appRoleId -eq $mailRole.id }
        $write.Uri | Should -Be "v1.0/servicePrincipals/$($graphSp.id)/appRoleAssignedTo"
        $write.Body.principalId | Should -Be $script:Responder.id
    }

    It 'is idempotent: a second run writes nothing and reports exists' {
        $config = New-TestConfig -QuickWins 'phishing', 'deviceMalware'
        $null = & $script:Grant -ConfigPath $config @script:P
        $writes = $global:SoarTestDir.Writes.Count
        $second = & $script:Grant -ConfigPath $config @script:P
        $global:SoarTestDir.Writes.Count | Should -Be $writes
        @($second | Where-Object Outcome -NE 'exists') | Should -BeNullOrEmpty
    }

    It 'grants only what is missing when some roles already exist' {
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:GraphAppId 'User.Read.All'
        $result = & $script:Grant -ConfigPath (New-TestConfig) @script:P
        ($result | Where-Object Value -EQ 'User.Read.All').Outcome | Should -Be 'exists'
        ($result | Where-Object Value -EQ 'GroupMember.Read.All').Outcome | Should -Be 'granted'
        @($global:SoarTestDir.Writes | Where-Object { $_.Body.principalId -eq $script:Responder.id }).Count | Should -Be 4
    }

    It 'with -WhatIf writes nothing and lists what it would grant' {
        $result = & $script:Grant -ConfigPath (New-TestConfig -QuickWins 'riskySignIn') @script:P -WhatIf
        $global:SoarTestDir.Writes.Count | Should -Be 0
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Method -ne 'GET' }
        ($result | Where-Object Value -EQ 'User.EnableDisableAccount.All').Outcome | Should -Be 'would grant'
        ($result | Where-Object Value -EQ 'Responder.Invoke').Outcome | Should -Be 'would grant'
    }

    It 'reports extra roles but never removes them' {
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:GraphAppId 'Directory.ReadWrite.All'
        $result = & $script:Grant -ConfigPath (New-TestConfig) @script:P -WarningVariable w 3>$null
        ($result | Where-Object Value -EQ 'Directory.ReadWrite.All').Outcome | Should -Be 'extra (not removed)'
        $w | Should -Match 'Directory.ReadWrite.All'
        @($global:SoarTestDir.Writes | Where-Object Method -EQ 'DELETE') | Should -BeNullOrEmpty
    }

    It 'treats Machine.ReadWrite.All as satisfying Machine.Read.All' {
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:MdeAppId 'Machine.ReadWrite.All'
        $result = & $script:Grant -ConfigPath (New-TestConfig -QuickWins 'enrichmentComment') @script:P
        ($result | Where-Object Value -EQ 'Machine.Read.All').Outcome | Should -Be 'exists'
        Get-FakeAssignedValue $global:SoarTestDir $script:Responder.id $script:MdeAppId | Should -Not -Contain 'Machine.Read.All'
    }

    It 'grants the deploy identity Application.Read.All, and Responder.Invoke only with -DeploySmokeTest' {
        $null = & $script:Grant -ConfigPath (New-TestConfig) @script:P -DeployPrincipalId $script:Deploy.id
        Get-FakeAssignedValue $global:SoarTestDir $script:Deploy.id $script:GraphAppId | Should -Be @('Application.Read.All')
        @($global:SoarTestDir.Assignments | Where-Object { $_.principalId -eq $script:Deploy.id -and $_.resourceId -eq $script:ResponderApp.id }) | Should -BeNullOrEmpty

        $null = & $script:Grant -ConfigPath (New-TestConfig) @script:P -DeployPrincipalId $script:Deploy.id -DeploySmokeTest 3>$null
        @($global:SoarTestDir.Assignments | Where-Object { $_.principalId -eq $script:Deploy.id -and $_.resourceId -eq $script:ResponderApp.id }).Count | Should -Be 1
    }

    It 'refuses to run against the wrong tenant' {
        Mock Get-MgContext { New-FakeContext -TenantId '99999999-9999-9999-9999-999999999999' }
        { & $script:Grant -ConfigPath (New-TestConfig) @script:P } | Should -Throw '*expected 11111111*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'refuses to run when not connected' {
        Mock Get-MgContext { $null }
        { & $script:Grant -ConfigPath (New-TestConfig) @script:P } | Should -Throw '*Not connected*'
    }

    It 'fails before granting anything when a role cannot be resolved' {
        $mde = $global:SoarTestDir.ServicePrincipals | Where-Object appId -EQ $script:MdeAppId
        $mde.appRoles = @($mde.appRoles | Where-Object value -NE 'Machine.Isolate')
        { & $script:Grant -ConfigPath (New-TestConfig -QuickWins 'deviceMalware') @script:P 3>$null } | Should -Throw '*cannot be resolved*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'fails when a principal ID does not exist (for example a client ID was passed)' {
        $bad = $script:P.Clone()
        $bad.ResponderPrincipalId = New-TestGuid
        { & $script:Grant -ConfigPath (New-TestConfig) @bad } | Should -Throw "*isn't a service principal*"
    }

    It 'never picks a delegated scope with the same name as an app role' {
        $graphSp = $global:SoarTestDir.ServicePrincipals | Where-Object appId -EQ $script:GraphAppId
        $graphSp.appRoles = @($graphSp.appRoles | Where-Object value -NE 'User.Read.All') + (New-FakeAppRole 'User.Read.All' -MemberTypes @('User'))
        { & $script:Grant -ConfigPath (New-TestConfig) @script:P 3>$null } | Should -Throw '*cannot be resolved*'
    }

    It 'refuses when -DeployPrincipalId matches responder or Logic App principal ID' {
        { & $script:Grant -ConfigPath (New-TestConfig) @script:P -DeployPrincipalId $script:Responder.id } | Should -Throw '*must be separate*'
        { & $script:Grant -ConfigPath (New-TestConfig) @script:P -DeployPrincipalId $script:LogicApp.id } | Should -Throw '*must be separate*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }
}

Describe 'Test-AppRoles' {
    BeforeEach {
        $global:SoarTestDir = New-FakeDirectory
        $script:Responder = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'id-soar-responder'
        $script:LogicApp = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'la-soar'
        $script:ResponderApp = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'soar-responder' -Type 'Application' -AppRoles @(New-FakeAppRole 'Responder.Invoke')

        Mock Get-MgContext { New-FakeContext }
        Mock Invoke-MgGraphRequest { Invoke-FakeGraph -Directory $global:SoarTestDir -Method $Method -Uri $Uri -Body $Body }
        Mock Write-Host {}

        $script:Config = New-TestConfig -QuickWins 'phishing'
        foreach ($v in $script:Always + 'IdentityRiskyUser.ReadWrite.All', 'SecurityAnalyzedMessage.ReadWrite.All', 'User.RevokeSessions.All') {
            Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:GraphAppId $v
        }
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:MdeAppId 'Ti.ReadWrite.All'
    }

    It 'exits 0 when everything required is granted' {
        $json = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson 3>$null
        $LASTEXITCODE | Should -Be 0
        $report = $json | ConvertFrom-Json
        $report.ok | Should -BeTrue
        $report.summary.missing | Should -Be 0
        $report.summary.present | Should -Be 8
    }

    It 'exits 1 and names the role when a required role is missing' {
        $graphSp = $global:SoarTestDir.ServicePrincipals | Where-Object appId -EQ $script:GraphAppId
        $revoke = ($graphSp.appRoles | Where-Object value -EQ 'User.RevokeSessions.All').id
        $global:SoarTestDir.Assignments.RemoveAll({ param($a) $a.appRoleId -eq $revoke }) | Out-Null

        $json = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson 3>$null
        $LASTEXITCODE | Should -Be 1
        $report = $json | ConvertFrom-Json
        $report.ok | Should -BeFalse
        $report.missing[0].value | Should -Be 'User.RevokeSessions.All'
        $report.missing[0].reasons | Should -Contain 'quickWins.phishing'
    }

    It 'detects drift when a quick win is enabled after the last grant' {
        $config = New-TestConfig -QuickWins 'phishing', 'inboxRules' -Name 'drift.json'
        $json = & $script:Test -ConfigPath $config -ResponderPrincipalId $script:Responder.id -AsJson 3>$null
        $LASTEXITCODE | Should -Be 1
        ($json | ConvertFrom-Json).missing.value | Should -Be @('MailboxSettings.ReadWrite')
    }

    It 'warns but exits 0 on extra roles, and exits 1 with -Strict' {
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:MdeAppId 'Machine.Isolate'

        $json = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson -WarningVariable w 3>$null
        $LASTEXITCODE | Should -Be 0
        ($json | ConvertFrom-Json).extra.value | Should -Be @('Machine.Isolate')
        $w | Should -Match 'Extra: id-soar-responder holds WindowsDefenderATP Machine.Isolate'

        $json = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson -Strict 3>$null
        $LASTEXITCODE | Should -Be 1
        ($json | ConvertFrom-Json).ok | Should -BeFalse
    }

    It 'ignores roles held on other resources when looking for extras' {
        Add-FakeAssignment $global:SoarTestDir $script:Responder.id $script:ResponderApp.appId 'Responder.Invoke'
        $json = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson -Strict 3>$null
        $LASTEXITCODE | Should -Be 0
        ($json | ConvertFrom-Json).summary.extra | Should -Be 0
    }

    It 'checks Responder.Invoke on the Logic App identity when asked' {
        $params = @{ ConfigPath = $script:Config; ResponderPrincipalId = $script:Responder.id; LogicAppPrincipalId = $script:LogicApp.id; ResponderAppClientId = $script:ResponderApp.appId; AsJson = $true }
        $json = & $script:Test @params 3>$null
        $LASTEXITCODE | Should -Be 1
        ($json | ConvertFrom-Json).missing[0].principal | Should -Be 'la-soar'

        Add-FakeAssignment $global:SoarTestDir $script:LogicApp.id $script:ResponderApp.appId 'Responder.Invoke'
        $null = & $script:Test @params 3>$null
        $LASTEXITCODE | Should -Be 0
    }

    It 'never writes' {
        $null = & $script:Test -ConfigPath (New-TestConfig -QuickWins 'deviceMalware' -Name 'w.json') -ResponderPrincipalId $script:Responder.id -AsJson 3>$null
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Method -ne 'GET' }
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'agrees with Grant-AppRoles: after a grant, the check passes' {
        # A fresh identity, so the phishing roles granted in BeforeEach don't count as extra under -Strict.
        $fresh = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'id-soar-responder-2'
        $config = New-TestConfig -QuickWins 'deviceMalware', 'riskyOAuthConsent', 'enrichmentComment' -Name 'agree.json'
        $null = & (Join-Path $script:ScriptsRoot 'Grant-AppRoles.ps1') -ConfigPath $config -ResponderPrincipalId $fresh.id `
            -LogicAppPrincipalId $script:LogicApp.id -ResponderAppClientId $script:ResponderApp.appId -Confirm:$false 3>$null
        $null = & $script:Test -ConfigPath $config -ResponderPrincipalId $fresh.id `
            -LogicAppPrincipalId $script:LogicApp.id -ResponderAppClientId $script:ResponderApp.appId -AsJson -Strict 3>$null
        $LASTEXITCODE | Should -Be 0
    }

    It 'succeeds with Grant-AppRoles and Test-AppRoles -Strict when tenant has no WindowsDefenderATP service principal and MDE plan is 0' {
        $global:SoarTestDir.ServicePrincipals.RemoveAll({ param($sp) $sp.appId -eq $script:MdeAppId }) | Out-Null
        $fresh = Add-FakeServicePrincipal -Directory $global:SoarTestDir -DisplayName 'id-soar-responder-nomde'
        $config = New-TestConfig -QuickWins 'enrichmentComment', 'phishing', 'riskySignIn' -Extra @{
            licences = @{ defenderForEndpointPlan = 0; entraIdP2 = $false }
        } -Name 'nomde.json'

        $grant = & (Join-Path $script:ScriptsRoot 'Grant-AppRoles.ps1') -ConfigPath $config -ResponderPrincipalId $fresh.id `
            -LogicAppPrincipalId $script:LogicApp.id -ResponderAppClientId $script:ResponderApp.appId -Confirm:$false 3>$null
        @($grant | Where-Object Resource -EQ 'WindowsDefenderATP') | Should -BeNullOrEmpty

        $json = & $script:Test -ConfigPath $config -ResponderPrincipalId $fresh.id `
            -LogicAppPrincipalId $script:LogicApp.id -ResponderAppClientId $script:ResponderApp.appId -AsJson -Strict 3>$null
        $LASTEXITCODE | Should -Be 0
        ($json | ConvertFrom-Json).ok | Should -BeTrue
    }

    It 'connects with an Azure CLI token without printing it when -UseAzCliToken is set' {
        Mock Invoke-SoarAzCli { 'fake-token-value' }
        Mock Connect-MgGraph {}
        $out = & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson -UseAzCliToken 3>$null
        Should -Invoke Connect-MgGraph -Times 1 -ParameterFilter { $AccessToken -is [securestring] }
        ($out -join "`n") | Should -Not -Match 'fake-token-value'
    }

    It 'fails cleanly when -UseAzCliToken receives an empty token' {
        Mock Invoke-SoarAzCli { '   ' }
        { & $script:Test -ConfigPath $script:Config -ResponderPrincipalId $script:Responder.id -AsJson -UseAzCliToken } | Should -Throw '*empty Microsoft Graph access token*'
    }
}

Describe 'Get-SoarGraphAll' {
    It 'refuses an @odata.nextLink pointing outside Microsoft Graph or carrying userinfo (<NextLink>)' -ForEach @(
        @{ NextLink = 'https://evil.example/v1.0/users' }
        @{ NextLink = 'https://user@graph.microsoft.com/v1.0/users?$skiptoken=1' }
        @{ NextLink = 'https://graph.microsoft.com:8443/v1.0/users?$skiptoken=1' }
        @{ NextLink = '//evil.example/v1.0/users' }
    ) {
        $global:SoarTestNextLink = $NextLink
        Mock Invoke-MgGraphRequest { @{ value = @(@{ id = '1' }); '@odata.nextLink' = $global:SoarTestNextLink } }
        { Get-SoarGraphAll -Uri 'v1.0/users' | Out-Null } | Should -Throw '*outside Microsoft Graph*'
    }

    It 'refuses unexpected or traversal relative @odata.nextLink (<NextLink>)' -ForEach @(
        @{ NextLink = 'users?$skiptoken=1' }
        @{ NextLink = 'v1.0/../evil' }
    ) {
        $global:SoarTestNextLink = $NextLink
        Mock Invoke-MgGraphRequest { @{ value = @(@{ id = '1' }); '@odata.nextLink' = $global:SoarTestNextLink } }
        { Get-SoarGraphAll -Uri 'v1.0/users' | Out-Null } | Should -Throw '*unexpected relative Graph @odata.nextLink*'
    }

    It 'fails rather than return a short list when a page has no value (<Name>)' -ForEach @(
        @{ Name = 'null'; Page = $null }
        @{ Name = 'no value'; Page = @{ error = 'x' } }
    ) {
        $global:SoarTestPage = $Page
        Mock Invoke-MgGraphRequest {
            if ($Uri -like '*skiptoken*') { return $global:SoarTestPage }
            @{ value = @(@{ id = '1' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?$skiptoken=1' }
        }
        { Get-SoarGraphAll -Uri 'v1.0/users?$select=id' | Out-Null } | Should -Throw '*without a value list for v1.0/users.'
    }

    It 'returns nothing for an empty collection' {
        Mock Invoke-MgGraphRequest { @{ value = @() } }
        @(Get-SoarGraphAll -Uri 'v1.0/users').Count | Should -Be 0
    }
}

AfterAll { Remove-SoarTestGlobal }
