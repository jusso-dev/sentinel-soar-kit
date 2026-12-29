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
        @{ Name = 'riskySignIn'; Graph = @('IdentityRiskEvent.Read.All', 'IdentityRiskyUser.ReadWrite.All', 'User.EnableDisableAccount.All', 'User.RevokeSessions.All'); Mde = @() }
        @{ Name = 'inboxRules'; Graph = @('MailboxSettings.ReadWrite'); Mde = @() }
        @{ Name = 'riskyOAuthConsent'; Graph = @('Application.Read.All', 'DelegatedPermissionGrant.ReadWrite.All', 'User.RevokeSessions.All'); Mde = @() }
        @{ Name = 'deviceMalware'; Graph = @(); Mde = @('Machine.CollectForensics', 'Machine.Isolate', 'Machine.Read.All', 'Machine.RestrictExecution', 'Machine.Scan') }
        @{ Name = 'enrichmentComment'; Graph = @('IdentityRiskEvent.Read.All', 'IdentityRiskyUser.Read.All'); Mde = @('Machine.Read.All') }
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

    It 'counts a quick win the config does not mention as on, like the responder does' {
        $path = New-TestConfig
        $config = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
        $all = @($config.quickWins.Keys)
        $config.quickWins.Remove('inboxRules')
        $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path
        $roles = & $script:Script -ConfigPath $path
        ($roles | Where-Object Value -EQ 'MailboxSettings.ReadWrite').Reasons | Should -Be @('quickWins.inboxRules')

        $config.Remove('quickWins')
        $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path
        Get-RoleValue (& $script:Script -ConfigPath $path) 'Graph' | Should -Be (Get-RoleValue (& $script:Script -ConfigPath (New-TestConfig -QuickWins $all)) 'Graph')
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

    It 'omits WindowsDefenderATP roles when licences.defenderForEndpointPlan is 0' {
        $config = New-TestConfig -QuickWins 'enrichmentComment', 'phishing', 'riskySignIn' -Extra @{
            licences = @{ defenderForEndpointPlan = 0; entraIdP2 = $true }
        }
        $roles = & $script:Script -ConfigPath $config
        Get-RoleValue $roles 'WindowsDefenderATP' | Should -BeNullOrEmpty
        Get-RoleValue $roles 'Graph' | Should -Contain 'User.Read.All'
    }

    It 'omits Identity Protection roles when licences.entraIdP2 is false' {
        $config = New-TestConfig -QuickWins 'enrichmentComment', 'phishing', 'riskySignIn' -Extra @{
            licences = @{ defenderForEndpointPlan = 2; entraIdP2 = $false }
        }
        $roles = & $script:Script -ConfigPath $config
        $graph = Get-RoleValue $roles 'Graph'
        $graph | Should -Not -Contain 'IdentityRiskyUser.Read.All'
        $graph | Should -Not -Contain 'IdentityRiskyUser.ReadWrite.All'
        $graph | Should -Not -Contain 'IdentityRiskEvent.Read.All'
        $graph | Should -Contain 'User.RevokeSessions.All'
        $graph | Should -Contain 'User.EnableDisableAccount.All'
    }
}

AfterAll { Remove-SoarTestGlobal }

Describe 'Get-PermissionMap for JSON playbooks' {
    BeforeAll {
        $script:Catalog = Get-Content (Join-Path $script:RepoRoot 'playbooks/catalog.json') -Raw | ConvertFrom-Json -AsHashtable
        $script:Map = & $script:Script
    }

    It 'knows every action and source a playbook can use' {
        foreach ($action in $script:Catalog.actions) {
            $script:Map.Actions.ContainsKey($action.name) | Should -BeTrue -Because $action.name
            foreach ($source in @($action.sources) + @($action.targets | ForEach-Object { $_.sources })) { $script:Map.Sources.ContainsKey($source) | Should -BeTrue -Because "$source ($($action.name))" }
        }
        foreach ($fact in $script:Catalog.facts | Where-Object { $_.source }) { $script:Map.Sources.ContainsKey($fact.source) | Should -BeTrue -Because $fact.name }
        $script:Map.Actions.Count | Should -Be $script:Catalog.actions.Count
    }

    It 'adds what a playbook''s actions and facts need, with the playbook as the reason' {
        $roles = & $script:Script -ConfigPath (New-TestConfig -Extra @{ playbooks = @{ 'malicious-file' = 'DryRun'; 'password-spray' = 'Enforce' } })
        Get-RoleValue $roles 'WindowsDefenderATP' | Should -Be @('Machine.Read.All', 'Machine.Scan', 'Machine.StopAndQuarantine', 'Ti.ReadWrite.All')
        Get-RoleValue $roles 'Graph' | Should -Be @(($script:Always + 'IdentityRiskEvent.Read.All', 'IdentityRiskyUser.Read.All', 'User-PasswordProfile.ReadWrite.All', 'User.RevokeSessions.All') | Sort-Object)
        ($roles | Where-Object Value -EQ 'Machine.StopAndQuarantine').Reasons | Should -Be @('playbooks.malicious-file')
    }

    It 'adds nothing for a playbook that is off' {
        $roles = & $script:Script -ConfigPath (New-TestConfig -Extra @{ playbooks = @{ 'malicious-file' = 'Off' } })
        Get-RoleValue $roles 'WindowsDefenderATP' | Should -Be @('Ti.ReadWrite.All')
    }

    It 'uses the client''s own copy when it has one' {
        $path = New-TestConfig -Extra @{ playbooks = @{ 'malicious-file' = 'DryRun' } }
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'playbooks') -Force
        Set-Content (Join-Path $TestDrive 'playbooks/malicious-file.json') '{ "id": "malicious-file", "steps": [ { "do": "tag-incident", "when": { "fact": "user.isAdmin", "is": true } } ] }'
        try {
            $roles = & $script:Script -ConfigPath $path
            Get-RoleValue $roles 'WindowsDefenderATP' | Should -Be @('Ti.ReadWrite.All')
            Get-RoleValue $roles 'Graph' | Should -Contain 'IdentityRiskyUser.Read.All'
        }
        finally { Remove-Item (Join-Path $TestDrive 'playbooks') -Recurse -Force }
    }

    It 'warns about a playbook that doesn''t exist' {
        $null = & $script:Script -ConfigPath (New-TestConfig -Extra @{ playbooks = @{ nope = 'DryRun' } }) -WarningVariable warnings -WarningAction SilentlyContinue
        "$warnings" | Should -BeLike "*no playbook called 'nope'*"
    }

    It 'warns and refuses path traversal in playbook IDs' {
        $null = & $script:Script -ConfigPath (New-TestConfig -Extra @{ playbooks = @{ '../escape' = 'DryRun' } }) -WarningVariable warnings -WarningAction SilentlyContinue
        "$warnings" | Should -BeLike "*isn't a valid playbook ID*"
    }

    It 'handles a playbook step with an unknown target cleanly under StrictMode' {
        $path = New-TestConfig -Extra @{ playbooks = @{ 'unknown-target' = 'DryRun' } }
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'playbooks') -Force
        Set-Content (Join-Path $TestDrive 'playbooks/unknown-target.json') '{ "id": "unknown-target", "steps": [ { "do": "revoke-sessions", "to": "nonexistentTarget" } ] }'
        try {
            $roles = & $script:Script -ConfigPath $path
            Get-RoleValue $roles 'Graph' | Should -Contain 'User.RevokeSessions.All'
        }
        finally { Remove-Item (Join-Path $TestDrive 'playbooks') -Recurse -Force }
    }
}

Describe 'Playbook schema' {
    # What an editor shows an author must agree with the reader CI and the responder use.
    It 'accepts every playbook in the library (<_>)' -ForEach @(Get-ChildItem (Join-Path $PSScriptRoot '../../playbooks') -Filter '*.json' | Where-Object Name -NE 'catalog.json' | ForEach-Object Name) {
        $json = Get-Content (Join-Path $script:RepoRoot "playbooks/$_") -Raw
        Test-Json -Json $json -SchemaFile (Join-Path $script:RepoRoot 'schemas/playbook.schema.json') | Should -BeTrue
    }

    It 'refuses <What>' -ForEach @(
        @{ What = 'an unknown action'; Step = '{ "do": "format-disk" }' }
        @{ What = 'an unknown setting'; Step = '{ "do": "revoke-sessions", "wen": {} }' }
        @{ What = 'automatic isolation'; Step = '{ "do": "isolate-device", "approval": "automatic" }' }
        @{ What = 'a missing message'; Step = '{ "do": "notify-teams" }' }
        @{ What = 'a reserved tag'; Step = '{ "do": "tag-incident", "with": { "tags": ["soar-clean"] } }' }
        @{ What = 'an unknown fact'; Step = '{ "do": "revoke-sessions", "when": { "fact": "user.mood", "is": "bad" } }' }
    ) {
        $json = "{ `"id`": `"a-a`", `"name`": `"N`", `"description`": `"D`", `"owner`": `"O`", `"trigger`": { `"everyIncident`": true }, `"steps`": [ $Step ] }"
        Test-Json -Json $json -SchemaFile (Join-Path $script:RepoRoot 'schemas/playbook.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }
}
