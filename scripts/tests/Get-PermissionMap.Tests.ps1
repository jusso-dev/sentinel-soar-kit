BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'Get-PermissionMap.ps1'
    $script:Always = @('GroupMember.Read.All', 'RoleManagement.Read.Directory', 'ThreatHunting.Read.All', 'User.Read.All')

    function Get-RoleValue {
        param([object[]] $Roles, [string] $Resource)
        @($Roles | Where-Object Resource -EQ $Resource | ForEach-Object Value | Sort-Object)
    }
}

Describe 'Get-PermissionMap' {
    It 'returns only the always-on roles when no quick win is enabled' {
        $roles = & $script:Script -ConfigPath (New-TestConfig)
        Get-RoleValue $roles 'Graph' | Should -Be $script:Always
        Get-RoleValue $roles 'WindowsDefenderATP' | Should -Be @('Ti.ReadWrite.All')
    }

    It 'adds only the roles for the enabled quick win (<Name>)' -ForEach @(
        @{ Name = 'phishing'; Graph = @('IdentityRiskyUser.ReadWrite.All', 'SecurityAnalyzedMessage.ReadWrite.All', 'User.RevokeSessions.All'); Mde = @() }
        @{ Name = 'riskySignIn'; Graph = @('IdentityRiskyUser.ReadWrite.All', 'User.EnableDisableAccount.All', 'User.RevokeSessions.All'); Mde = @() }
        @{ Name = 'inboxRules'; Graph = @('MailboxSettings.ReadWrite'); Mde = @() }
        @{ Name = 'riskyOAuthConsent'; Graph = @('Application.Read.All', 'DelegatedPermissionGrant.ReadWrite.All'); Mde = @() }
        @{ Name = 'deviceMalware'; Graph = @(); Mde = @('Machine.CollectForensics', 'Machine.Isolate', 'Machine.Read.All', 'Machine.RestrictExecution', 'Machine.Scan') }
        @{ Name = 'enrichmentComment'; Graph = @('IdentityRiskyUser.Read.All'); Mde = @('Machine.Read.All') }
        @{ Name = 'severityNotify'; Graph = @(); Mde = @() }
        @{ Name = 'weeklyReport'; Graph = @(); Mde = @() }
    ) {
        $roles = & $script:Script -ConfigPath (New-TestConfig -QuickWins $Name)
        Get-RoleValue $roles 'Graph' | Should -Be @(($script:Always + $Graph) | Sort-Object -Unique)
        Get-RoleValue $roles 'WindowsDefenderATP' | Should -Be @((@('Ti.ReadWrite.All') + $Mde) | Sort-Object -Unique)
    }

    It 'drops IdentityRiskyUser.Read.All when ReadWrite.All is also required, and keeps both reasons' {
        $roles = & $script:Script -ConfigPath (New-TestConfig -QuickWins 'phishing', 'enrichmentComment')
        Get-RoleValue $roles 'Graph' | Should -Not -Contain 'IdentityRiskyUser.Read.All'
        ($roles | Where-Object Value -EQ 'IdentityRiskyUser.ReadWrite.All').Reasons | Should -Contain 'quickWins.enrichmentComment'
    }

    It 'lists every reason for a role shared by several quick wins' {
        $roles = & $script:Script -ConfigPath (New-TestConfig -QuickWins 'phishing', 'riskySignIn')
        ($roles | Where-Object Value -EQ 'User.RevokeSessions.All').Reasons | Should -Be @('quickWins.phishing', 'quickWins.riskySignIn')
        ($roles | Where-Object Value -EQ 'Ti.ReadWrite.All').Reasons | Should -Be @('always')
    }

    Context 'password change without a risk policy' {
        It 'adds User-PasswordProfile.ReadWrite.All when phishing.forcePasswordChangeWithoutRiskPolicy is true' {
            $config = New-TestConfig -QuickWins 'phishing' -Extra @{ phishing = @{ forcePasswordChangeWithoutRiskPolicy = $true } }
            $role = & $script:Script -ConfigPath $config | Where-Object Value -EQ 'User-PasswordProfile.ReadWrite.All'
            $role.Reasons | Should -Be @('phishing.forcePasswordChangeWithoutRiskPolicy')
        }

        It 'does not add it when the setting is false' {
            $config = New-TestConfig -QuickWins 'phishing' -Extra @{ phishing = @{ forcePasswordChangeWithoutRiskPolicy = $false } }
            Get-RoleValue (& $script:Script -ConfigPath $config) 'Graph' | Should -Not -Contain 'User-PasswordProfile.ReadWrite.All'
        }

        It 'does not add it when phishing itself is disabled' {
            $config = New-TestConfig -QuickWins 'riskySignIn' -Extra @{ phishing = @{ forcePasswordChangeWithoutRiskPolicy = $true } }
            Get-RoleValue (& $script:Script -ConfigPath $config) 'Graph' | Should -Not -Contain 'User-PasswordProfile.ReadWrite.All'
        }

        It 'matches the key the kit template uses' {
            $template = Get-Content (Join-Path $script:RepoRoot 'clients/_template/soar.config.json') -Raw | ConvertFrom-Json -AsHashtable
            $map = Import-PowerShellDataFile (Join-Path $script:ScriptsRoot 'SoarPermissionMap.psd1')
            $paths = $map.Conditional[0].Settings
            $found = $paths | Where-Object {
                $node = $template
                foreach ($segment in $_.Split('.')) {
                    if ($node -isnot [System.Collections.IDictionary] -or -not $node.Contains($segment)) { return $false }
                    $node = $node[$segment]
                }
                $true
            }
            $found | Should -Not -BeNullOrEmpty -Because 'the template should carry the setting the map reads'
        }
    }

    It 'accepts object toggles with an enabled property' {
        $config = New-TestConfig -Extra @{ quickWins = @{ inboxRules = @{ enabled = $true }; phishing = @{ enabled = $false } } }
        $graph = Get-RoleValue (& $script:Script -ConfigPath $config) 'Graph'
        $graph | Should -Contain 'MailboxSettings.ReadWrite'
        $graph | Should -Not -Contain 'SecurityAnalyzedMessage.ReadWrite.All'
    }

    It 'warns about an enabled quick win it does not know and grants nothing for it' {
        $config = New-TestConfig -QuickWins 'somethingNew'
        $roles = & $script:Script -ConfigPath $config -WarningVariable warnings 3>$null
        $warnings | Should -Match 'somethingNew'
        Get-RoleValue $roles 'Graph' | Should -Be $script:Always
    }

    It 'knows every quick win in the kit template' {
        $template = Get-Content (Join-Path $script:RepoRoot 'clients/_template/soar.config.json') -Raw | ConvertFrom-Json -AsHashtable
        $map = Import-PowerShellDataFile (Join-Path $script:ScriptsRoot 'SoarPermissionMap.psd1')
        foreach ($name in $template['quickWins'].Keys) { $map.QuickWins.Keys | Should -Contain $name }
    }

    It 'returns the raw map without -ConfigPath' {
        $map = & $script:Script
        $map.Resources.Graph.AppId | Should -Be $script:GraphAppId
        $map.Resources.WindowsDefenderATP.AppId | Should -Be $script:MdeAppId
    }

    It 'contains role names only, never GUIDs' {
        $text = Get-Content (Join-Path $script:ScriptsRoot 'SoarPermissionMap.psd1') -Raw
        $guids = [regex]::Matches($text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}') | ForEach-Object Value
        $guids | Sort-Object -Unique | Should -Be @($script:GraphAppId, $script:MdeAppId | Sort-Object)
    }

    It 'emits JSON with -AsJson' {
        $json = & $script:Script -ConfigPath (New-TestConfig -QuickWins 'inboxRules') -AsJson
        ($json | ConvertFrom-Json).Value | Should -Contain 'MailboxSettings.ReadWrite'
    }
}

AfterAll { Remove-SoarTestGlobal }
