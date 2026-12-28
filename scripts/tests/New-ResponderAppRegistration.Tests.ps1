[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'New-ResponderAppRegistration.ps1'
}

Describe 'New-ResponderAppRegistration' {
    BeforeEach {
        $global:SoarTestDir = New-FakeDirectory
        Mock Get-MgContext { New-FakeContext }
        Mock Invoke-MgGraphRequest { Invoke-FakeGraph -Directory $global:SoarTestDir -Method $Method -Uri $Uri -Body $Body }
        Mock Write-Host {}
        $script:P = @{ Client = 'contoso'; TenantId = $script:TenantId; Confirm = $false }
    }

    It 'creates a single-tenant app with the role, identifier URI and service principal' {
        $result = & $script:Script @script:P

        $global:SoarTestDir.Applications.Count | Should -Be 1
        $app = $global:SoarTestDir.Applications[0]
        $app.displayName | Should -Be 'soar-responder-contoso'
        $app.signInAudience | Should -Be 'AzureADMyOrg'
        $app.api.requestedAccessTokenVersion | Should -Be 2
        $app.identifierUris | Should -Be @('api://soar-responder-contoso')
        $role = @($app.appRoles)
        $role.Count | Should -Be 1
        $role[0].value | Should -Be 'Responder.Invoke'
        $role[0].allowedMemberTypes | Should -Be @('Application')
        $role[0].isEnabled | Should -BeTrue

        $sp = $global:SoarTestDir.ServicePrincipals | Where-Object appId -EQ $app.appId
        $sp.appRoleAssignmentRequired | Should -BeTrue

        $result.ResponderAppClientId | Should -Be $app.appId
        $result.ResponderAppIdUri | Should -Be 'api://soar-responder-contoso'
        $result.InvokeRoleId | Should -Be $role[0].id
    }

    It 'prints settings that can be pasted into soar.config.json as they are' {
        $global:SoarTestPrinted = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:SoarTestPrinted.Add("$Object") }
        $result = & $script:Script @script:P
        $global:SoarTestPrinted | Should -Contain 'Add to clients/contoso/soar.config.json, under "deployment":'
        $settings = '{' + (($global:SoarTestPrinted | Where-Object { $_ -like '*responderApp*:*' }) -join '') + '}' | ConvertFrom-Json
        $settings.responderAppClientId | Should -Be $result.ResponderAppClientId
        $settings.responderAppIdUri | Should -Be 'api://soar-responder-contoso'
    }

    It 'is idempotent: a second run changes nothing and keeps the role ID' {
        $first = & $script:Script @script:P
        $writes = $global:SoarTestDir.Writes.Count
        $second = & $script:Script @script:P
        $global:SoarTestDir.Writes.Count | Should -Be $writes
        $second.Actions | Should -Be @('no change')
        $second.InvokeRoleId | Should -Be $first.InvokeRoleId
        $global:SoarTestDir.Applications.Count | Should -Be 1
    }

    It 'keeps existing app roles and URIs when adding its own' {
        $other = New-FakeAppRole 'Other.Role'
        $global:SoarTestDir.Applications.Add(@{ id = (New-TestGuid); appId = (New-TestGuid); displayName = 'soar-responder-contoso'; signInAudience = 'AzureADMyOrg'
                identifierUris = @('api://existing'); appRoles = @($other); api = @{ requestedAccessTokenVersion = 2 } })
        $null = & $script:Script @script:P
        $app = $global:SoarTestDir.Applications[0]
        @($app.appRoles).value | Should -Be @('Other.Role', 'Responder.Invoke')
        $app.identifierUris | Should -Be @('api://existing', 'api://soar-responder-contoso')
    }

    It 'with -WhatIf writes nothing' {
        $result = & $script:Script -Client contoso -TenantId $script:TenantId -WhatIf
        $global:SoarTestDir.Writes.Count | Should -Be 0
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Method -ne 'GET' }
        $result.Actions | Should -Contain 'would create application'
    }

    It 'with -WhatIf on an existing app writes nothing' {
        $null = & $script:Script @script:P
        $global:SoarTestDir.Applications[0].identifierUris = @()
        $writes = $global:SoarTestDir.Writes.Count
        $null = & $script:Script -Client contoso -TenantId $script:TenantId -WhatIf
        $global:SoarTestDir.Writes.Count | Should -Be $writes
    }

    It 'tries again while Entra copies the application it just created' {
        $global:SoarTestNotYet = 1
        Mock Start-Sleep {}
        Mock Invoke-MgGraphRequest { $global:SoarTestNotYet--; throw "The appId of the service principal does not reference a valid application object." } -ParameterFilter {
            $Method -eq 'POST' -and $Uri -eq 'v1.0/servicePrincipals' -and $global:SoarTestNotYet -gt 0
        }
        $result = & $script:Script @script:P
        $result.Actions | Should -Contain 'created service principal'
        @($global:SoarTestDir.ServicePrincipals | Where-Object displayName -EQ 'soar-responder-contoso').Count | Should -Be 1
        Should -Invoke Start-Sleep -Times 1 -Exactly
    }

    It 'explains how to fall back when the tenant refuses the custom URI' {
        $global:SoarTestDir.FailIdentifierUri = $true
        { & $script:Script @script:P } | Should -Throw '*-UseDefaultIdentifierUri*'
    }

    It 'uses the default api://appId URI with -UseDefaultIdentifierUri' {
        $global:SoarTestDir.FailIdentifierUri = $true
        $result = & $script:Script @script:P -UseDefaultIdentifierUri
        $result.ResponderAppIdUri | Should -Be "api://$($result.ResponderAppClientId)"
    }

    It 'refuses a multi-tenant app with the same name' {
        $global:SoarTestDir.Applications.Add(@{ id = (New-TestGuid); appId = (New-TestGuid); displayName = 'soar-responder-contoso'; signInAudience = 'AzureADMultipleOrgs'
                identifierUris = @(); appRoles = @(); api = @{} })
        { & $script:Script @script:P } | Should -Throw '*single tenant*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'refuses when several apps share the name' {
        1..2 | ForEach-Object { $global:SoarTestDir.Applications.Add(@{ id = (New-TestGuid); appId = (New-TestGuid); displayName = 'soar-responder-contoso'; signInAudience = 'AzureADMyOrg'; identifierUris = @(); appRoles = @(); api = @{} }) }
        { & $script:Script @script:P } | Should -Throw '*Found 2 applications*'
    }

    It 'refuses to change an existing Responder.Invoke role that is not an application role' {
        $global:SoarTestDir.Applications.Add(@{ id = (New-TestGuid); appId = (New-TestGuid); displayName = 'soar-responder-contoso'; signInAudience = 'AzureADMyOrg'
                identifierUris = @(); appRoles = @(New-FakeAppRole 'Responder.Invoke' -MemberTypes @('User')); api = @{ requestedAccessTokenVersion = 2 } })
        { & $script:Script @script:P } | Should -Throw "*isn't an enabled Application role*"
    }

    It 'refuses when an application has duplicate Responder.Invoke roles' {
        $global:SoarTestDir.Applications.Add(@{ id = (New-TestGuid); appId = (New-TestGuid); displayName = 'soar-responder-contoso'; signInAudience = 'AzureADMyOrg'
                identifierUris = @(); appRoles = @(New-FakeAppRole 'Responder.Invoke'; New-FakeAppRole 'Responder.Invoke'); api = @{ requestedAccessTokenVersion = 2 } })
        { & $script:Script @script:P } | Should -Throw '*2 app roles with value Responder.Invoke*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'refuses the wrong tenant' {
        Mock Get-MgContext { New-FakeContext -TenantId '99999999-9999-9999-9999-999999999999' }
        { & $script:Script @script:P } | Should -Throw '*expected*'
    }

    It 'emits JSON with -AsJson' {
        $json = & $script:Script @script:P -AsJson
        ($json | ConvertFrom-Json).ResponderAppIdUri | Should -Be 'api://soar-responder-contoso'
    }

    It 'URL-encodes display names containing ampersands and quotes' {
        $first = & $script:Script @script:P -DisplayName "soar R&D's responder"
        $second = & $script:Script @script:P -DisplayName "soar R&D's responder"
        $second.ResponderAppClientId | Should -Be $first.ResponderAppClientId
        $second.Actions | Should -Be @('no change')
    }
}

AfterAll { Remove-SoarTestGlobal }
