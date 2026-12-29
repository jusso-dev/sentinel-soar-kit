[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helpers; files in TestDrive.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function New-TestRepo {
        # A Git repo with one client, two library playbooks, and a first commit. Returns its root.
        $root = Join-Path $TestDrive "repo-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path "$root/clients/acme", "$root/playbooks" -Force
        Set-Content "$root/clients/acme/soar.config.json" '{ "mode": "DryRun", "playbooks": { "one": "DryRun", "two": "Off" } }'
        Set-Content "$root/clients/acme/release.json" '{ "updates": { "automatic": true }, "environments": { "pilot": { "version": "v1.0.0" }, "prod": { "version": "v1.0.0" } } }'
        Set-Content "$root/clients/acme/params.prod.bicepparam" 'x'
        Set-Content "$root/playbooks/one.json" '{ "id": "one", "steps": [1], "tests": [1] }'
        Set-Content "$root/playbooks/two.json" '{ "id": "two" }'
        & git -C $root init -q -b main
        & git -C $root config user.email t@example.com
        & git -C $root config user.name t
        & git -C $root config commit.gpgsign false
        $null = Save-Commit $root
        return $root
    }

    function Save-Commit {
        param([string] $Root)
        & git -C $Root add -A
        & git -C $Root commit -q --allow-empty -m x
        return (& git -C $Root rev-parse HEAD)
    }

    function Get-Plan {
        param([string] $Root, [hashtable] $Deployments, [string] $Environment = 'prod', [switch] $Force)
        $path = Join-Path $TestDrive "$([guid]::NewGuid()).json"
        $Deployments | ConvertTo-Json -Depth 5 | Set-Content $path
        & (Join-Path $script:ScriptsRoot 'Get-GitOpsPlan.ps1') -DeploymentsPath $path -Root $Root -Force:$Force | Where-Object Environment -EQ $Environment
    }

    function New-Deployment {
        param([string] $Sha, [string] $State = 'success', [int] $Hour = 1)
        @{ sha = $Sha; state = $State; createdAt = "2026-12-01T$($Hour.ToString('00')):00:00Z" }
    }
}

Describe 'Get-GitOpsPlan' {
    BeforeEach {
        $script:Repo = New-TestRepo
        $script:First = & git -C $script:Repo rev-parse HEAD
    }

    It 'deploys an environment that has never been deployed' {
        (Get-Plan $script:Repo @{}).Action | Should -Be 'deploy'
    }

    It 'does nothing when what is live matches Git' {
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First) }).Action | Should -Be 'none'
    }

    It 'deploys when <What> changes' -ForEach @(
        @{ What = 'a setting'; File = 'clients/acme/soar.config.json'; Text = '{ "mode": "Enforce", "playbooks": { "one": "DryRun", "two": "Off" } }' }
        @{ What = 'the release'; File = 'clients/acme/release.json'; Text = '{ "updates": { "automatic": true }, "environments": { "pilot": { "version": "v1.0.0" }, "prod": { "version": "v1.1.0" } } }' }
        @{ What = 'its parameters'; File = 'clients/acme/params.prod.bicepparam'; Text = 'y' }
    ) {
        Set-Content "$script:Repo/$File" $Text
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First) }).Action | Should -Be 'deploy'
    }

    It 'only publishes playbooks when <What> changes' -ForEach @(
        @{ What = 'a playbook in use'; File = 'playbooks/one.json'; Text = '{ "id": "one", "steps": [2] }' }
        @{ What = 'the client''s list'; File = 'clients/acme/soar.config.json'; Text = '{ "mode": "DryRun", "playbooks": { "one": "Enforce", "two": "Off" } }' }
        @{ What = 'the client''s own copy'; File = 'clients/acme/playbooks/one.json'; Text = '{ "id": "one", "steps": [3] }' }
    ) {
        $null = New-Item -ItemType Directory -Path (Split-Path "$script:Repo/$File") -Force
        Set-Content "$script:Repo/$File" $Text
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First) }).Action | Should -Be 'playbooks'
    }

    It 'does nothing when <What> changes' -ForEach @(
        @{ What = 'a playbook nobody runs'; File = 'playbooks/two.json'; Text = '{ "id": "two", "x": 1 }' }
        @{ What = 'only a test'; File = 'playbooks/one.json'; Text = '{ "tests": [2], "id": "one", "steps": [1] }' }
        @{ What = 'only formatting'; File = 'clients/acme/soar.config.json'; Text = "{`n  `"playbooks`": { `"two`": `"Off`", `"one`": `"DryRun`" },`n  `"mode`": `"DryRun`" }" }
        @{ What = 'the other environment''s release'; File = 'clients/acme/release.json'; Text = '{ "updates": { "automatic": false }, "environments": { "pilot": { "version": "v2.0.0" }, "prod": { "version": "v1.0.0", "since": "2026-01-01" } } }' }
    ) {
        Set-Content "$script:Repo/$File" $Text
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First) }).Action | Should -Be 'none'
    }

    It 'remembers playbooks published since the last deployment, and a later deployment publishes them too' {
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [2] }'
        $second = Save-Commit $script:Repo
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First); 'acme-prod-playbooks' = @(New-Deployment $second -Hour 2) }).Action | Should -Be 'none'
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $second -Hour 3); 'acme-prod-playbooks' = @(New-Deployment $script:First -Hour 2) }).Action | Should -Be 'none'
        # An old publish after which the playbook changed again.
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [4] }'
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $script:First); 'acme-prod-playbooks' = @(New-Deployment $second -Hour 2) }).Action | Should -Be 'playbooks'
    }

    It 'republishes when a deployment approved late finished after a newer publish' {
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [2] }'
        $second = Save-Commit $script:Repo
        # Started first, waited for approval, and finished last, so it put the old playbooks back.
        $late = New-Deployment $script:First -Hour 1
        $late.updatedAt = '2026-12-01T09:00:00Z'
        $newer = New-Deployment $second -Hour 2
        $newer.updatedAt = '2026-12-01T02:05:00Z'
        (Get-Plan $script:Repo @{ 'acme-prod' = @($late); 'acme-prod-playbooks' = @($newer) }).Action | Should -Be 'playbooks'
    }

    It 'waits while a deployment is <State>' -ForEach @(@{ State = 'waiting' }, @{ State = 'in_progress' }, @{ State = 'queued' }, @{ State = 'pending' }) {
        (Get-Plan $script:Repo @{ 'acme-prod' = @((New-Deployment -Sha $script:First -State $State -Hour 5), (New-Deployment $script:First)) }).Action | Should -Be 'wait'
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment -Sha $script:First -State $State -Hour 5) } -Force).Action | Should -Be 'wait'
    }

    It 'does not retry the same failure, but tries again once something changes or when forced' {
        Set-Content "$script:Repo/clients/acme/params.prod.bicepparam" 'y'
        $second = Save-Commit $script:Repo
        $state = @{ 'acme-prod' = @((New-Deployment -Sha $second -State 'failure' -Hour 2), (New-Deployment $script:First)) }
        (Get-Plan $script:Repo $state).Action | Should -Be 'failed'
        (Get-Plan $script:Repo $state -Force).Action | Should -Be 'deploy'
        Set-Content "$script:Repo/clients/acme/params.prod.bicepparam" 'z'
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo $state).Action | Should -Be 'deploy'
    }

    It 'deploys when a change that failed halfway is taken back: <What>' -ForEach @(
        # The app settings are written early on, so the client can be in Enforce while Git says DryRun again.
        @{ What = 'a mode'; File = 'clients/acme/soar.config.json'; Text = '{ "mode": "Enforce", "playbooks": { "one": "DryRun", "two": "Off" } }' }
        @{ What = 'a release'; File = 'clients/acme/release.json'; Text = '{ "environments": { "pilot": { "version": "v1.0.0" }, "prod": { "version": "v1.1.0" } } }' }
    ) {
        $before = Get-Content "$script:Repo/$File" -Raw
        Set-Content "$script:Repo/$File" $Text
        $second = Save-Commit $script:Repo
        Set-Content "$script:Repo/$File" $before -NoNewline
        $third = Save-Commit $script:Repo
        foreach ($failed in 'failure', 'error') {
            $plan = Get-Plan $script:Repo @{ 'acme-prod' = @((New-Deployment -Sha $second -State $failed -Hour 2), (New-Deployment $script:First)) }
            $plan.Action | Should -Be 'deploy'
            $plan.Reason | Should -Match 'stopped partway'
        }
        # Once that deployment is through there's nothing left to do, and if it fails too it isn't tried for ever.
        $all = (New-Deployment -Sha $second -State 'failure' -Hour 2), (New-Deployment $script:First)
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $third -Hour 3) + $all }).Action | Should -Be 'none'
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment $third -State 'failure' -Hour 3) + $all }).Action | Should -Be 'failed'
    }

    It 'leaves a newer commit alone when an older run comes later: <What>' -ForEach @(
        # Two merges close together can be planned in either order, and running an old run again uses its old commit.
        @{ What = 'the settings went live'; File = 'clients/acme/soar.config.json'; Text = '{ "mode": "Off", "playbooks": { "one": "DryRun", "two": "Off" } }'; Where = 'acme-prod'; State = 'success' }
        @{ What = 'the settings failed'; File = 'clients/acme/soar.config.json'; Text = '{ "mode": "Off", "playbooks": { "one": "DryRun", "two": "Off" } }'; Where = 'acme-prod'; State = 'failure' }
        @{ What = 'a playbook went live'; File = 'playbooks/one.json'; Text = '{ "id": "one", "steps": [2] }'; Where = 'acme-prod-playbooks'; State = 'success' }
    ) {
        Set-Content "$script:Repo/$File" $Text
        $newer = Save-Commit $script:Repo
        $records = @{ 'acme-prod' = @(New-Deployment $script:First); 'acme-prod-playbooks' = @() }
        $records[$Where] = @(New-Deployment $newer -State $State -Hour 2) + $records[$Where]
        & git -C $script:Repo checkout -q --detach $script:First
        foreach ($force in $false, $true) {
            $plan = Get-Plan $script:Repo $records -Force:$force
            $plan.Action | Should -Be 'none' -Because $plan.Reason
            $plan.Reason | Should -Match 'older than'
        }
    }

    It 'does not deploy again because an old job was run again and stopped: <Where>' -ForEach @(@{ Where = 'acme-prod' }, @{ Where = 'acme-prod-playbooks' }) {
        Set-Content "$script:Repo/clients/acme/params.prod.bicepparam" 'y'
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [2] }'
        $newer = Save-Commit $script:Repo
        $records = @{ 'acme-prod' = @(New-Deployment $newer -Hour 2); 'acme-prod-playbooks' = @() }
        $records[$Where] = @(New-Deployment $script:First -State 'failure' -Hour 3) + $records[$Where]
        $plan = Get-Plan $script:Repo $records
        $plan.Action | Should -Be 'none' -Because $plan.Reason
    }

    It 'publishes again when a playbook change that failed is taken back' {
        $before = Get-Content "$script:Repo/playbooks/one.json" -Raw
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [2] }'
        $second = Save-Commit $script:Repo
        Set-Content "$script:Repo/playbooks/one.json" $before -NoNewline
        $third = Save-Commit $script:Repo
        $failed = New-Deployment -Sha $second -State 'failure' -Hour 2
        $full = @(New-Deployment $script:First)
        (Get-Plan $script:Repo @{ 'acme-prod' = $full; 'acme-prod-playbooks' = @($failed) }).Action | Should -Be 'playbooks'
        (Get-Plan $script:Repo @{ 'acme-prod' = $full; 'acme-prod-playbooks' = @((New-Deployment $third -Hour 3), $failed) }).Action | Should -Be 'none'
    }

    It 'does not retry a failed playbook publish until playbooks change or forced' {
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [2] }'
        $second = Save-Commit $script:Repo
        $state = @{ 'acme-prod' = @(New-Deployment $script:First -Hour 1); 'acme-prod-playbooks' = @(New-Deployment -Sha $second -State 'failure' -Hour 2) }
        (Get-Plan $script:Repo $state).Action | Should -Be 'failed'
        (Get-Plan $script:Repo $state -Force).Action | Should -Be 'deploy'
        Set-Content "$script:Repo/playbooks/one.json" '{ "id": "one", "steps": [3] }'
        $null = Save-Commit $script:Repo
        (Get-Plan $script:Repo $state).Action | Should -Be 'playbooks'
    }

    It 'deploys when the live commit is gone from the history' {
        (Get-Plan $script:Repo @{ 'acme-prod' = @(New-Deployment ('a' * 40)) }).Action | Should -Be 'deploy'
    }

    It 'leaves an environment with no version alone' {
        Set-Content "$script:Repo/clients/acme/release.json" '{ "updates": { "automatic": true }, "environments": { "prod": { "version": "" } } }'
        $null = Save-Commit $script:Repo
        Get-Plan $script:Repo @{} | Should -BeNullOrEmpty
    }
}

Describe 'Get-UpdatePlan' {
    BeforeAll {
        $script:Releases = Join-Path $TestDrive 'releases.json'
        @(
            @{ tagName = 'v1.0.0'; publishedAt = '2026-11-01T00:00:00Z'; isDraft = $false; isPrerelease = $false }
            @{ tagName = 'v1.0.1'; publishedAt = '2026-11-10T00:00:00Z'; isDraft = $false; isPrerelease = $false }
            @{ tagName = 'v1.9.0'; publishedAt = '2026-11-15T00:00:00Z'; isDraft = $false; isPrerelease = $false }
            @{ tagName = 'v1.10.0'; publishedAt = '2026-11-30T00:00:00Z'; isDraft = $false; isPrerelease = $false }
            @{ tagName = 'v1.11.0'; publishedAt = '2026-11-20T00:00:00Z'; isDraft = $true; isPrerelease = $false }
            @{ tagName = 'v1.12.0'; publishedAt = '2026-11-20T00:00:00Z'; isDraft = $false; isPrerelease = $true }
            @{ tagName = 'nightly'; publishedAt = '2026-11-20T00:00:00Z'; isDraft = $false; isPrerelease = $false }
            @{ tagName = 'v2.0.0'; publishedAt = '2026-11-20T00:00:00Z'; isDraft = $false; isPrerelease = $false }
        ) | ConvertTo-Json | Set-Content $script:Releases

        function Get-Update {
            param([string] $Release, [string] $Environment = 'pilot', [hashtable] $Deployments, [string] $Now = '2026-12-01')
            $root = Join-Path $TestDrive "u-$([guid]::NewGuid())"
            $null = New-Item -ItemType Directory -Path "$root/clients/acme" -Force
            Set-Content "$root/clients/acme/release.json" $Release
            $params = @{ ReleasesPath = $script:Releases; Root = $root; Now = [datetime]::Parse($Now, [cultureinfo]::InvariantCulture) }
            if ($Deployments) {
                $params.DeploymentsPath = Join-Path $root 'd.json'
                $Deployments | ConvertTo-Json -Depth 5 | Set-Content $params.DeploymentsPath
            }
            & (Join-Path $script:ScriptsRoot 'Get-UpdatePlan.ps1') @params | Where-Object Environment -EQ $Environment
        }
    }

    It 'with "<Allow>" and <Wait> days, v1.0.0 moves to <Expected>' -ForEach @(
        @{ Allow = 'patch'; Wait = 0; Expected = 'v1.0.1' }
        # 1.10 is newer than 1.9, which text sorting gets wrong.
        @{ Allow = 'minor'; Wait = 0; Expected = 'v1.10.0' }
        # 1.10.0 is only a day old.
        @{ Allow = 'minor'; Wait = 3; Expected = 'v1.9.0' }
        @{ Allow = 'major'; Wait = 3; Expected = 'v2.0.0' }
        @{ Allow = 'minor'; Wait = 60; Expected = $null }
    ) {
        (Get-Update "{ `"updates`": { `"automatic`": true, `"allow`": `"$Allow`", `"waitDays`": $Wait }, `"environments`": { `"pilot`": { `"version`": `"v1.0.0`" } } }").To | Should -Be $Expected
    }

    It 'stays put when <Why>' -ForEach @(
        @{ Why = 'updates are off'; Updates = '"automatic": false'; Version = 'v1.0.0' }
        @{ Why = 'updates are paused'; Updates = '"automatic": true, "pause": "change freeze"'; Version = 'v1.0.0' }
        @{ Why = 'it has no version yet'; Updates = '"automatic": true'; Version = '' }
        @{ Why = 'it is already ahead'; Updates = '"automatic": true, "allow": "major"'; Version = 'v9.0.0' }
        @{ Why = 'the only newer release is a bigger step'; Updates = '"automatic": true, "allow": "minor"'; Version = 'v1.12.0' }
    ) {
        $result = Get-Update "{ `"updates`": { $Updates }, `"environments`": { `"pilot`": { `"version`": `"$Version`" } } }"
        $result.To | Should -BeNullOrEmpty
        $result.Reason | Should -Not -BeNullOrEmpty
    }

    Context 'prod follows pilot' {
        BeforeAll {
            $script:Follow = '{ "updates": { "automatic": true, "waitDays": 0 }, "environments": { "pilot": { "version": "v1.9.0", "since": "2026-11-20" }, "prod": { "version": "v1.0.0", "follows": "pilot", "soakDays": 7 } } }'
        }

        It 'takes the release pilot runs, not the newest one' {
            (Get-Update -Release $script:Follow -Environment prod -Deployments @{ 'acme-pilot' = @(@{ sha = 'x'; state = 'success' }) }).To | Should -Be 'v1.9.0'
        }

        It 'waits out the soak time' {
            (Get-Update -Release $script:Follow -Environment prod -Now '2026-11-26').To | Should -BeNullOrEmpty
            (Get-Update -Release $script:Follow -Environment prod -Now '2026-11-27').To | Should -Be 'v1.9.0'
        }

        It 'waits when pilot''s last deployment is <State>' -ForEach @(@{ State = 'failure' }, @{ State = 'waiting' }) {
            (Get-Update -Release $script:Follow -Environment prod -Deployments @{ 'acme-pilot' = @(@{ sha = 'x'; state = $State }, @{ sha = 'y'; state = 'success' }) }).To | Should -BeNullOrEmpty
        }

        It 'judges pilot by the deployment that finished last, not started last' {
            $deployments = @{
                'acme-pilot' = @(
                    @{ sha = 'newer-start'; state = 'success'; createdAt = '2026-11-21T02:00:00Z'; updatedAt = '2026-11-21T02:05:00Z' }
                    @{ sha = 'older-start-late-fail'; state = 'failure'; createdAt = '2026-11-21T01:00:00Z'; updatedAt = '2026-11-21T09:00:00Z' }
                )
            }
            (Get-Update -Release $script:Follow -Environment prod -Deployments $deployments).To | Should -BeNullOrEmpty
        }

        It 'waits when pilot was never deployed or has no date' {
            (Get-Update -Release $script:Follow -Environment prod -Deployments @{ 'acme-pilot' = @() }).To | Should -BeNullOrEmpty
            (Get-Update -Release $script:Follow.Replace(', "since": "2026-11-20"', '') -Environment prod).To | Should -BeNullOrEmpty
        }
    }
}

Describe 'Test-DeploymentOrder' {
    It 'lets <What> go on: exit <Exit>' -ForEach @(
        @{ What = 'the newest commit'; Commit = 'newer'; Live = 'first', 'newer'; Exit = 0; Says = 'Nothing newer' }
        @{ What = 'a first deployment'; Commit = 'first'; Live = @(); Exit = 0; Says = 'Nothing newer' }
        @{ What = 'an old job that is run again'; Commit = 'first'; Live = 'newer', 'first'; Exit = 1; Says = '::error::.*Nothing was changed' }
        @{ What = 'a commit after one that is gone from the history'; Commit = 'first'; Live = @('gone'); Exit = 0; Says = 'Nothing newer' }
    ) {
        $repo = New-TestRepo
        $at = @{ first = (& git -C $repo rev-parse HEAD); newer = (Save-Commit $repo); gone = 'a' * 40 }
        $path = Join-Path $TestDrive "$([guid]::NewGuid()).json"
        @{ 'acme-prod' = @(); 'acme-prod-playbooks' = @($Live | ForEach-Object { New-Deployment $at[$_] }) } | ConvertTo-Json -Depth 5 | Set-Content $path
        $out = & (Join-Path $script:ScriptsRoot 'Test-DeploymentOrder.ps1') -DeploymentsPath $path -Commit $at[$Commit] -Root $repo
        $LASTEXITCODE | Should -Be $Exit -Because "$out"
        "$out" | Should -Match $Says
    }

    It 'warns and goes on when GitHub cannot say' {
        $path = Join-Path $TestDrive 'broken.json'
        Set-Content $path '{ not json'
        $out = & (Join-Path $script:ScriptsRoot 'Test-DeploymentOrder.ps1') -DeploymentsPath $path -Commit ('a' * 40) -Root $TestDrive
        $LASTEXITCODE | Should -Be 0
        "$out" | Should -Match '^::warning::'
    }
}

Describe 'Set-ClientRelease' {
    It 'sets the version and date and leaves the rest of the file as it was' {
        $root = Join-Path $TestDrive 'rel'
        $null = New-Item -ItemType Directory -Path "$root/clients/acme" -Force
        Copy-Item (Join-Path $script:RepoRoot 'clients/_template/release.json') "$root/clients/acme/release.json"
        $before = Get-Content "$root/clients/acme/release.json" -Raw
        & (Join-Path $script:ScriptsRoot 'Set-ClientRelease.ps1') -Client acme -Environment pilot -Version v1.2.0 -Date '2026-12-01' -Root $root
        $after = Get-Content "$root/clients/acme/release.json" -Raw
        $after | Should -BeExactly $before.Replace("`"pilot`": {`n      `"version`": `"`"", "`"pilot`": {`n      `"version`": `"v1.2.0`",`n      `"since`": `"2026-12-01`"")
        Test-Json -Json $after -SchemaFile (Join-Path $script:RepoRoot 'schemas/release.schema.json') | Should -BeTrue
        { & (Join-Path $script:ScriptsRoot 'Set-ClientRelease.ps1') -Client acme -Environment dev -Version v1.2.0 -Root $root } | Should -Throw '*no dev environment*'
    }

    It 'going from <From> to <To> with <What> parameter file: <Then>' -ForEach @(
        @{ From = 'v2.0.0'; To = 'v1.0.0'; What = 'an untouched'; Edit = ''; Then = 'fits' }
        @{ From = 'v1.0.0'; To = 'v2.0.0'; What = 'an untouched'; Edit = ''; Then = 'fits' }
        @{ From = 'v2.0.0'; To = 'v1.0.0'; What = 'an edited'; Edit = '// ours'; Then = 'left alone' }
        @{ From = 'v2.0.0'; To = 'v3.0.0'; What = 'an untouched'; Edit = ''; Then = 'left alone' }
    ) {
        $root = Join-Path $TestDrive ([guid]::NewGuid())
        New-ReleasedRepo -Path $root -Config @{ client = 'acme' } -Versions @{ prod = $From }
        $file = Join-Path $root 'clients/acme/params.prod.bicepparam'
        if ($Edit) { Add-Content $file $Edit }
        $before = Get-Content $file -Raw
        $PSNativeCommandUseErrorActionPreference = $true # as auto-update.yml sets it
        $warned = & (Join-Path $script:ScriptsRoot 'Set-ClientRelease.ps1') -Client acme -Environment prod -Version $To -Root $root 3>&1
        $PSNativeCommandUseErrorActionPreference = $false
        (Get-Content (Join-Path $root 'clients/acme/release.json') -Raw | ConvertFrom-Json).environments.prod.version | Should -Be $To
        if ($Then -eq 'fits') {
            Get-Content $file -Raw | Should -BeExactly ((git -C $root show "${To}:clients/_template/params.prod.bicepparam") -join "`n" | ForEach-Object { "$_`n" })
            $warned | Should -BeNullOrEmpty
        }
        else {
            Get-Content $file -Raw | Should -BeExactly $before
            "$warned" | Should -Match 'stays as it is'
        }
    }
}

Describe 'Publish-Playbooks' {
    BeforeAll {
        $script:Tool = Join-Path $TestDrive 'soar-stub.ps1'
        # Stands in for the soar tool: writes a bundle, or fails like a bad playbook would.
        Set-Content $script:Tool @'
if ($env:SOAR_STUB_FAIL) { Write-Output 'bad playbook'; $global:LASTEXITCODE = 2; return }
$out = $args[[array]::IndexOf($args, '--out') + 1]
Set-Content -LiteralPath $out -NoNewline -Value '{ "playbooks": [ { "mode": "DryRun", "definition": { "id": "ransomware" } } ] }'
$global:LASTEXITCODE = 0
'@
        $script:Params = @{ Client = 'acme'; ResourceGroup = 'rg'; FunctionAppName = 'func'; SoarTool = $script:Tool; Commit = 'a' * 40; Confirm = $false }
    }

    BeforeEach {
        $global:SoarTestAz = [System.Collections.Generic.List[string]]::new()
        $global:SoarTestUrl = 'https://stsoarfnacme.blob.core.windows.net/soar-content/playbooks.json'
        $global:SoarTestTamper = $false
        Mock Write-Host {}
        Mock Invoke-SoarAzCli {
            $global:SoarTestAz.Add($Arguments -join ' ')
            $file = if ($Arguments -contains '--file') { $Arguments[[array]::IndexOf($Arguments, '--file') + 1] }
            if ($Arguments -contains 'appsettings') { return $global:SoarTestUrl }
            if ($Arguments -contains 'upload') { $global:SoarTestBlob = Get-Content -LiteralPath $file -Raw }
            if ($Arguments -contains 'download') { Set-Content -LiteralPath $file -NoNewline -Value ($global:SoarTestTamper ? 'other' : $global:SoarTestBlob) }
        }
    }

    AfterEach { $env:SOAR_STUB_FAIL = $null }
    AfterAll { Remove-SoarTestGlobal }

    It 'uploads with the signed-in identity to the blob the Function app reads, then checks it' {
        & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params
        $upload = $global:SoarTestAz | Where-Object { $_ -like 'storage blob upload*' }
        $upload | Should -BeLike '*--account-name stsoarfnacme --container-name soar-content --name playbooks.json --auth-mode login*'
        $upload | Should -BeLike '*--overwrite true*'
        $global:SoarTestAz[-1] | Should -BeLike 'storage blob download*'
    }

    It 'uploads nothing when a playbook is bad' {
        $env:SOAR_STUB_FAIL = '1'
        { & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params } | Should -Throw "*can't be published*"
        $global:SoarTestAz.Count | Should -Be 0
    }

    It 'waits for a new role assignment to take effect when asked to' {
        $global:SoarTestRefusals = 2
        Mock Start-Sleep {}
        Mock Invoke-SoarAzCli { $global:SoarTestRefusals--; if ($global:SoarTestRefusals -ge 0) { throw 'You do not have the required permissions' } } -ParameterFilter { $Arguments -contains 'upload' }
        Mock Invoke-SoarAzCli { Set-Content -LiteralPath $Arguments[[array]::IndexOf($Arguments, '--file') + 1] -NoNewline -Value '{ "playbooks": [ { "mode": "DryRun", "definition": { "id": "ransomware" } } ] }' } -ParameterFilter { $Arguments -contains 'download' }
        & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params -Attempts 3
        Should -Invoke Start-Sleep -Times 2 -Exactly
        $global:SoarTestRefusals = 2
        { & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params -Attempts 2 } | Should -Throw '*required permissions*'
    }

    It 'fails when what it reads back is different' {
        $global:SoarTestTamper = $true
        { & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params } | Should -Throw '*differs from what was uploaded*'
    }

    It 'refuses a release that doesn''t read playbooks, or a setting that isn''t a blob' {
        foreach ($url in '', 'https://evil.example/x', 'https://acct.blob.evil.example/soar-content/playbooks.json', 'https://stsoarfnacme.blob.core.windows.net/soar-content/../other.json', '@Microsoft.KeyVault(...)') {
            $global:SoarTestUrl = $url
            { & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @script:Params } | Should -Throw '*no usable*'
        }
        @($global:SoarTestAz | Where-Object { $_ -like '*upload*' }).Count | Should -Be 0
    }

    It 'fails cleanly when -SoarTool does not exist' {
        $bad = $script:Params.Clone()
        $bad.SoarTool = Join-Path $TestDrive 'missing-soar'
        { & (Join-Path $script:ScriptsRoot 'Publish-Playbooks.ps1') @bad } | Should -Throw '*Soar tool not found*'
        $global:SoarTestAz.Count | Should -Be 0
    }
}

Describe 'Get-DeploymentState' {
    It 'ignores null or whitespace environment entries without calling gh' {
        $ghStub = Join-Path $TestDrive 'gh-empty'
        Set-Content -LiteralPath $ghStub -Value "#!/bin/sh`nexit 99`n"
        chmod +x $ghStub
        $stubDir = Join-Path $TestDrive "empty-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path $stubDir
        Copy-Item -LiteralPath $ghStub -Destination (Join-Path $stubDir 'gh')
        $oldPath = $env:PATH
        try {
            $env:PATH = "$stubDir$([System.IO.Path]::PathSeparator)$oldPath"
            $json = & (Join-Path $script:ScriptsRoot 'Get-DeploymentState.ps1') -Repository 'owner/repo' -Environments @($null, '', '   ')
            $parsed = $json | ConvertFrom-Json -AsHashtable
            $parsed.Count | Should -Be 0
        }
        finally { $env:PATH = $oldPath }
    }

    It 'breaks same-second status ties using the numeric status ID' {
        $ghStub = Join-Path $TestDrive 'gh'
        Set-Content -LiteralPath $ghStub -Value @'
#!/bin/sh
case "$2" in
  */deployments\?*) printf '[{"id":42,"sha":"abc123","created_at":"2026-12-01T00:00:00Z"}]\n' ;;
  */statuses*)      printf '[{"id":200,"state":"success","created_at":"2026-12-01T00:00:05Z"},{"id":100,"state":"in_progress","created_at":"2026-12-01T00:00:05Z"}]\n' ;;
esac
'@
        chmod +x $ghStub
        $oldPath = $env:PATH
        try {
            $env:PATH = "$TestDrive$([System.IO.Path]::PathSeparator)$oldPath"
            $json = & (Join-Path $script:ScriptsRoot 'Get-DeploymentState.ps1') -Repository 'owner/repo' -Environments @('acme-prod')
            $parsed = $json | ConvertFrom-Json -AsHashtable
            $parsed['acme-prod'][0]['state'] | Should -Be 'success'
        }
        finally { $env:PATH = $oldPath }
    }
}
