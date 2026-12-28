[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'New-ProtectedGroups.ps1'
}

Describe 'New-ProtectedGroups' {
    BeforeEach {
        $global:SoarTestDir = New-FakeDirectory -PageSize 2
        foreach ($upn in 'breakglass1@contoso.example', 'breakglass2@contoso.example', 'svc-soar-teams@contoso.example', 'approver@contoso.example') {
            $global:SoarTestDir.Users.Add(@{ id = (New-TestGuid); userPrincipalName = $upn })
        }
        Mock Get-MgContext { New-FakeContext }
        Mock Invoke-MgGraphRequest { Invoke-FakeGraph -Directory $global:SoarTestDir -Method $Method -Uri $Uri -Body $Body }
        Mock Write-Host {}
        $script:P = @{ TenantId = $script:TenantId; Confirm = $false }
    }

    It 'creates both groups as plain security groups and returns their IDs' {
        $result = & $script:Script @script:P

        $global:SoarTestDir.Groups.Count | Should -Be 2
        foreach ($g in $global:SoarTestDir.Groups) {
            $g.securityEnabled | Should -BeTrue
            $g.mailEnabled | Should -BeFalse
            $g.isAssignableToRole | Should -BeFalse
            @($g.groupTypes).Count | Should -Be 0
        }
        ($result | Where-Object Group -EQ 'SOAR-Protected-Identities').ConfigKey | Should -Be 'protectedIdentities.groupId'
        ($result | Where-Object Group -EQ 'SOAR-Approvers').ConfigKey | Should -Be 'approvals.approverGroupId'
        $result.ObjectId | Should -Be @($global:SoarTestDir.Groups.id)
    }

    It 'adds members by UPN or object ID' {
        $svcId = ($global:SoarTestDir.Users | Where-Object userPrincipalName -EQ 'svc-soar-teams@contoso.example').id
        $null = & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example', $svcId -ApproverMembers 'approver@contoso.example'
        $protected = $global:SoarTestDir.Groups | Where-Object displayName -EQ 'SOAR-Protected-Identities'
        $global:SoarTestDir.Members[$protected.id].Count | Should -Be 2
        $global:SoarTestDir.Members[$protected.id] | Should -Contain $svcId
    }

    It 'is idempotent: a second run creates nothing and adds no member twice' {
        $members = 'breakglass1@contoso.example', 'breakglass2@contoso.example', 'svc-soar-teams@contoso.example'
        $null = & $script:Script @script:P -ProtectedMembers $members
        $writes = $global:SoarTestDir.Writes.Count
        $second = & $script:Script @script:P -ProtectedMembers $members
        $global:SoarTestDir.Writes.Count | Should -Be $writes
        $global:SoarTestDir.Groups.Count | Should -Be 2
        ($second | Where-Object Group -EQ 'SOAR-Protected-Identities').Actions | Should -Contain 'group exists'
        @(($second | Where-Object Group -EQ 'SOAR-Protected-Identities').Actions | Where-Object { $_ -like 'added*' }) | Should -BeNullOrEmpty
    }

    It 'adds only new members to an existing group (members paged)' {
        $null = & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example', 'breakglass2@contoso.example', 'svc-soar-teams@contoso.example'
        $result = & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example', 'approver@contoso.example'
        $actions = ($result | Where-Object Group -EQ 'SOAR-Protected-Identities').Actions
        $actions | Should -Contain 'member exists: breakglass1@contoso.example'
        $actions | Should -Contain 'added member: approver@contoso.example'
    }

    It 'with -WhatIf writes nothing' {
        $result = & $script:Script -TenantId $script:TenantId -ProtectedMembers 'breakglass1@contoso.example' -WhatIf
        $global:SoarTestDir.Writes.Count | Should -Be 0
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Method -ne 'GET' }
        $result[0].Actions | Should -Contain 'would create group'
        $result[0].Actions | Should -Contain 'would add member: breakglass1@contoso.example'
    }

    It 'fails before any change when a member does not exist' {
        { & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example', 'typo@contoso.example' } | Should -Throw "*typo@contoso.example*not found*"
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'refuses an existing group that is mail-enabled or a Microsoft 365 group' {
        $global:SoarTestDir.Groups.Add(@{ id = (New-TestGuid); displayName = 'SOAR-Approvers'; securityEnabled = $true; mailEnabled = $true; isAssignableToRole = $false; groupTypes = @('Unified') })
        { & $script:Script @script:P } | Should -Throw "*isn't a plain security group*"
    }

    It 'refuses duplicates' {
        1..2 | ForEach-Object { $global:SoarTestDir.Groups.Add(@{ id = (New-TestGuid); displayName = 'SOAR-Approvers'; securityEnabled = $true; mailEnabled = $false; isAssignableToRole = $false; groupTypes = @() }) }
        { & $script:Script @script:P } | Should -Throw '*Found 2 groups*'
    }

    It 'refuses the wrong tenant' {
        Mock Get-MgContext { New-FakeContext -TenantId '99999999-9999-9999-9999-999999999999' }
        { & $script:Script @script:P } | Should -Throw '*expected*'
    }

    It 'URL-encodes group names with ampersands and quotes in OData filters' {
        $result = & $script:Script @script:P -ProtectedGroupName "SOAR R&D's Protected"
        ($result | Where-Object Group -EQ "SOAR R&D's Protected").ObjectId | Should -Not -BeNullOrEmpty
        $second = & $script:Script @script:P -ProtectedGroupName "SOAR R&D's Protected"
        ($second | Where-Object Group -EQ "SOAR R&D's Protected").Actions | Should -Contain 'group exists'
    }

    It 'tries again while Entra copies a group it just created: <Message>' -ForEach @(
        @{ Message = "Resource '1' does not exist or one of its queried reference-property objects are not present." }
        @{ Message = "The source resource object or one of the objects being referenced don't exist." }
    ) {
        $global:SoarTestNotYet = 2
        $global:SoarTestMessage = $Message
        Mock Start-Sleep {}
        Mock Invoke-MgGraphRequest { $global:SoarTestNotYet--; throw $global:SoarTestMessage } -ParameterFilter { $Uri -like '*/members*' -and $global:SoarTestNotYet -gt 0 }
        $null = & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example'
        $protected = $global:SoarTestDir.Groups | Where-Object displayName -EQ 'SOAR-Protected-Identities'
        @($global:SoarTestDir.Members[$protected.id]).Count | Should -Be 1
        $global:SoarTestNotYet | Should -Be 0
        Should -Invoke Start-Sleep -Times 2 -Exactly
    }

    It 'does not try again for a group that was already there, or for another failure' {
        Mock Start-Sleep {}
        Mock Invoke-MgGraphRequest { throw 'Authorization_RequestDenied: Insufficient privileges.' } -ParameterFilter { $Uri -like '*/members/*' }
        { & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example' } | Should -Throw '*Insufficient privileges*'
        Mock Invoke-MgGraphRequest { throw 'Request_ResourceNotFound' } -ParameterFilter { $Uri -like '*/members/*' }
        { & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example' } | Should -Throw '*Request_ResourceNotFound*'
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'gets every scope it and the other onboarding scripts need from the sign-in in docs/deployment.md' {
        $guide = Get-Content (Join-Path $script:RepoRoot 'docs/deployment.md') -Raw
        $guide -match 'Connect-MgGraph -TenantId <tenant> -Scopes ([\w., ]+)' | Should -BeTrue
        $scopes = $Matches[1].Split(',').Trim()
        Mock Get-MgContext { $context = New-FakeContext; $context.AuthType = 'Delegated'; $context.Scopes = $scopes; $context }
        . (Join-Path $script:ScriptsRoot 'SoarCommon.ps1')
        foreach ($name in 'New-ProtectedGroups', 'New-ResponderAppRegistration', 'Grant-AppRoles') {
            $text = Get-Content (Join-Path $script:ScriptsRoot "$name.ps1") -Raw
            $needed = [regex]::Matches([regex]::Match($text, "-RequiredScopes ([^\n]+)").Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value }
            $needed | Should -Not -BeNullOrEmpty
            $null = Assert-SoarGraphConnection -RequiredScopes $needed -WarningVariable warned -WarningAction SilentlyContinue
            $warned | Should -BeNullOrEmpty -Because "$name needs $($needed -join ', ')"
        }
    }

    It 'refuses repeated Graph nextLink cycles' {
        Mock Invoke-MgGraphRequest { @{ value = @(); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/groups?$skiptoken=loop' } }
        { & $script:Script @script:P } | Should -Throw '*repeated Graph @odata.nextLink*'
    }

    It 'refuses identical protected and approver group names' {
        { & $script:Script @script:P -ProtectedGroupName 'SOAR-Same' -ApproverGroupName 'soar-same' } | Should -Throw '*must be different groups*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'refuses dot-segment user identities' {
        { & $script:Script @script:P -ProtectedMembers '..' } | Should -Throw '*Invalid user identity*'
        $global:SoarTestDir.Writes.Count | Should -Be 0
    }

    It 'deduplicates repeated members passed by both UPN and object ID' {
        $bgId = ($global:SoarTestDir.Users | Where-Object userPrincipalName -EQ 'breakglass1@contoso.example').id
        $result = & $script:Script @script:P -ProtectedMembers 'breakglass1@contoso.example', $bgId
        $protected = $global:SoarTestDir.Groups | Where-Object displayName -EQ 'SOAR-Protected-Identities'
        @($global:SoarTestDir.Members[$protected.id]).Count | Should -Be 1
        $actions = ($result | Where-Object Group -EQ 'SOAR-Protected-Identities').Actions
        $actions | Should -Contain 'added member: breakglass1@contoso.example'
        $actions | Should -Contain 'member exists: breakglass1@contoso.example'
    }
}

AfterAll { Remove-SoarTestGlobal }
