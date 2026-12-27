[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'dev/Send-SoarTestIncident.ps1'
    $script:Endpoint = 'https://dcr-soar-test.australiaeast-1.ingest.monitor.azure.com'
    $script:DcrId = 'dcr-0123456789abcdef0123456789abcdef'
    $script:TestUserId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    $script:TestAppId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
}

Describe 'Send-SoarTestIncident' {
    BeforeEach {
        $global:SoarTestAzCalls = [System.Collections.Generic.List[object]]::new()
        $global:SoarTestPostCalls = [System.Collections.Generic.List[hashtable]]::new()
        $global:SoarTestUserLookup = $script:TestUserId
        $global:SoarTestToken = 'fake-monitor-token'

        Mock Invoke-SoarAzCli {
            $global:SoarTestAzCalls.Add(@($Arguments))
            if ($Arguments[0] -eq 'ad') { return $global:SoarTestUserLookup }
            if ($Arguments[0] -eq 'account') { return $global:SoarTestToken }
            throw "Unexpected az call: $($Arguments -join ' ')"
        }
        Mock Invoke-RestMethod {
            $timeoutVar = Get-Variable -Name ConnectionTimeoutSeconds, TimeoutSec -ErrorAction SilentlyContinue |
                Where-Object { $null -ne $_.Value } | Select-Object -First 1
            $global:SoarTestPostCalls.Add(@{
                    Method             = $Method
                    Uri                = $Uri
                    Body               = $Body
                    ContentType        = $ContentType
                    Headers            = $Headers
                    TimeoutSec         = if ($timeoutVar) { $timeoutVar.Value } else { $null }
                    MaximumRedirection = $MaximumRedirection
                })
            return $null
        }

        $script:Base = @{
            IngestionEndpoint = $script:Endpoint
            DcrImmutableId    = $script:DcrId
            Confirm           = $false
        }
    }

    It 'sends a valid row for scenario <Scenario>' -ForEach @(
        @{ Scenario = 'user'; Extra = @{ UserUpn = 'soar-test-victim@contoso.example' }; Tag = '[respond-user]'; Severity = 'High'; Check = { param($r) $r.UserId -eq 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -and $r.UserName -eq 'soar-test-victim' -and $r.UserUPNSuffix -eq 'contoso.example' } }
        @{ Scenario = 'device'; Extra = @{}; Tag = '[respond-device]'; Severity = 'High'; Check = { param($r) $r.HostName -eq 'soar-test-vm01' -and $r.FileHash.Length -eq 64 } }
        @{ Scenario = 'ioc'; Extra = @{}; Tag = '[respond-ioc]'; Severity = 'Medium'; Check = { param($r) $r.IpAddress -eq '203.0.113.66' -and $r.Url -eq 'http://soar-test.example/login' -and $r.FileHash.Length -eq 64 } }
        @{ Scenario = 'email'; Extra = @{ UserUpn = 'soar-test-victim@contoso.example'; NetworkMessageId = 'msg-1'; Recipient = 'soar-test-victim@contoso.example' }; Tag = '[respond-email]'; Severity = 'Medium'; Check = { param($r) $r.NetworkMessageId -eq 'msg-1' -and $r.Recipient -eq 'soar-test-victim@contoso.example' } }
        @{ Scenario = 'inbox-rule'; Extra = @{ UserUpn = 'soar-test-victim@contoso.example' }; Tag = '[respond-inbox-rule]'; Severity = 'Medium'; Check = { param($r) $r.UserName -eq 'soar-test-victim' } }
        @{ Scenario = 'oauth-consent'; Extra = @{ UserUpn = 'soar-test-victim@contoso.example'; AppId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' }; Tag = '[respond-oauth-consent]'; Severity = 'Medium'; Check = { param($r) $r.AppId -eq 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' -and $r.AppName -eq 'SOAR test app' } }
        @{ Scenario = 'breakglass'; Extra = @{ UserUpn = 'soar-test-bg@contoso.example' }; Tag = '[breakglass]'; Severity = 'High'; Check = { param($r) $r.UserName -eq 'soar-test-bg' } }
        @{ Scenario = 'privileged-role'; Extra = @{ UserUpn = 'soar-test-admin@contoso.example' }; Tag = '[privileged-role]'; Severity = 'High'; Check = { param($r) $r.UserName -eq 'soar-test-admin' } }
        @{ Scenario = 'notify-high'; Extra = @{ UserUpn = 'soar-test-victim@contoso.example' }; Tag = ''; Severity = 'High'; Check = { param($r) $r.Title -like 'SOAR TEST High severity test incident *' } }
        @{ Scenario = 'benign'; Extra = @{}; Tag = ''; Severity = 'Low'; Check = { param($r) $r.Title -like 'SOAR TEST benign scanner *' } }
    ) {
        $out = & $script:Script @script:Base -Scenario $Scenario @Extra
        $out | Should -BeLike "Sent: * ($Severity).*"

        $global:SoarTestPostCalls.Count | Should -Be 1
        $post = $global:SoarTestPostCalls[0]
        $post.Method | Should -Be 'Post'
        $post.Uri | Should -Be "$script:Endpoint/dataCollectionRules/$script:DcrId/streams/Custom-SoarTest_CL?api-version=2023-01-01"
        $post.ContentType | Should -Be 'application/json'
        $post.Headers['Authorization'] | Should -Be 'Bearer fake-monitor-token'
        $post.TimeoutSec | Should -Be 30
        $post.MaximumRedirection | Should -Be 0

        $rows = @($post.Body | ConvertFrom-Json -AsHashtable)
        $rows.Count | Should -Be 1
        $row = $rows[0]
        $row.Severity | Should -Be $Severity
        if ($Tag) { $row.Title | Should -Match ([regex]::Escape($Tag)) }
        (& $Check $row) | Should -BeTrue
    }

    It 'skips user lookup when -UserObjectId is supplied and honours -Severity override' {
        $null = & $script:Script @script:Base -Scenario user -UserUpn 'soar-test-victim@contoso.example' -UserObjectId $script:TestUserId -Severity Low
        @($global:SoarTestAzCalls | Where-Object { $_[0] -eq 'ad' }).Count | Should -Be 0
        $row = ($global:SoarTestPostCalls[0].Body | ConvertFrom-Json -AsHashtable)[0]
        $row.Severity | Should -Be 'Low'
        $row.UserId | Should -Be $script:TestUserId
    }

    It 'makes no POST and fetches no Monitor token under -WhatIf' {
        $p = @{ IngestionEndpoint = $script:Endpoint; DcrImmutableId = $script:DcrId; Scenario = 'device'; WhatIf = $true }
        $null = & $script:Script @p
        $global:SoarTestPostCalls.Count | Should -Be 0
        @($global:SoarTestAzCalls | Where-Object { $_[0] -eq 'account' }).Count | Should -Be 0
    }

    It 'refuses non-test or malformed -UserUpn (<Upn>)' -ForEach @(
        @{ Upn = 'alice@contoso.example' }
        @{ Upn = 'soar-test-no-domain' }
        @{ Upn = 'soar-test-bad@localhost' }
    ) {
        { & $script:Script @script:Base -Scenario user -UserUpn $Upn } | Should -Throw '*soar-test-*'
        $global:SoarTestPostCalls.Count | Should -Be 0
    }

    It 'refuses non-test -Recipient on the email scenario' {
        { & $script:Script @script:Base -Scenario email -UserUpn 'soar-test-victim@contoso.example' -NetworkMessageId 'msg-1' -Recipient 'ceo@contoso.example' } |
            Should -Throw '*Recipient must be a valid soar-test-*'
        $global:SoarTestPostCalls.Count | Should -Be 0
    }

    It 'refuses malformed -IngestionEndpoint (<Uri>)' -ForEach @(
        @{ Uri = 'https://evil.example' }
        @{ Uri = 'http://dcr.ingest.monitor.azure.com' }
        @{ Uri = 'https://..ingest.monitor.azure.com' }
        @{ Uri = 'https://-bad.ingest.monitor.azure.com' }
    ) {
        { & $script:Script -Scenario device -IngestionEndpoint $Uri -DcrImmutableId $script:DcrId -Confirm:$false } | Should -Throw
        $global:SoarTestPostCalls.Count | Should -Be 0
    }

    It 'refuses malformed -DcrImmutableId, -UserObjectId and -AppId' {
        { & $script:Script -Scenario device -IngestionEndpoint $script:Endpoint -DcrImmutableId 'not-a-dcr' -Confirm:$false } | Should -Throw
        { & $script:Script @script:Base -Scenario user -UserUpn 'soar-test-victim@contoso.example' -UserObjectId 'not-a-guid' } | Should -Throw '*GUID*'
        { & $script:Script @script:Base -Scenario oauth-consent -UserUpn 'soar-test-victim@contoso.example' -AppId 'not-a-guid' } | Should -Throw '*GUID*'
    }

    It 'requires scenario-specific parameters' {
        { & $script:Script @script:Base -Scenario user } | Should -Throw '*-UserUpn is required*'
        { & $script:Script @script:Base -Scenario oauth-consent -UserUpn 'soar-test-victim@contoso.example' } | Should -Throw '*-AppId*'
        { & $script:Script @script:Base -Scenario email -UserUpn 'soar-test-victim@contoso.example' } | Should -Throw '*-NetworkMessageId and -Recipient*'
    }

    It 'fails cleanly when user lookup or Monitor token returns empty' {
        $global:SoarTestUserLookup = 'not-found'
        { & $script:Script @script:Base -Scenario user -UserUpn 'soar-test-victim@contoso.example' } | Should -Throw '*not found*'

        $global:SoarTestToken = ''
        { & $script:Script @script:Base -Scenario device } | Should -Throw '*No Azure Monitor token*'
    }
}

AfterAll { Remove-SoarTestGlobal }
