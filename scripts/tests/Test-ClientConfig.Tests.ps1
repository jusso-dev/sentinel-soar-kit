BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'Test-ClientConfig.ps1'

    function Get-TestRepo {
        # A scratch repo with the real schema and template, and one client copied from the template.
        param([string] $Client = 'acme', [scriptblock] $Edit)
        $root = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory -Path (Join-Path $root 'schemas'), (Join-Path $root "clients/$Client") -Force | Out-Null
        Copy-Item (Join-Path $script:RepoRoot 'schemas/*.schema.json') (Join-Path $root 'schemas')
        Copy-Item -Recurse (Join-Path $script:RepoRoot 'clients/_template') (Join-Path $root 'clients')
        $config = Get-Content (Join-Path $script:RepoRoot 'clients/_template/soar.config.json') -Raw | ConvertFrom-Json -AsHashtable
        $config.client = $Client
        if ($Edit) { & $Edit $config }
        $config | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $root "clients/$Client/soar.config.json")
        return $root
    }

    function Complete-TestConfig {
        # Fills in every template value, the way a finished onboarding would.
        param($c)
        $c.tenantId = '6a1c3b2e-1d4f-4c55-9d3a-2b7e8f9a0c11'
        $c.protectedIdentities.groupId = '7b2d4c3f-2e5a-4d66-8e4b-3c8f9a0b1d22'
        $c.approvals.approverGroupId = '8c3e5d4a-3f6b-4e77-9f5c-4d9a0b1c2e33'
        $c.allowlist.domains = @('acme.com.au')
        $c.noiseReduction.knownBenign[0].owner = 'secops@acme.com.au'
        $d = $c.deployment
        $d.sentinelWorkspaceResourceId = '/subscriptions/9d4f6e5b-4a7c-4f88-8a6d-5e0b1c2d3f44/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel'
        $d.responderAppClientId = '0e5a7f6c-5b8d-4a99-9b7e-6f1c2d3e4a55'
        $d.teamsTeamId = '1f6b8a7d-6c9e-4baa-8c8f-7a2d3e4f5b66'
        $d.teamsChannelId = '19:abc123@thread.tacv2'
        $d.breakGlassAccounts = @('bg01@acme.com.au')
        $d.alertEmailAddresses = @('oncall@msp.com.au')
    }
}

Describe 'Test-ClientConfig' {
    It 'passes the repo as committed (template and dev)' {
        & $script:Script | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'passes a client with every template value filled in' {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c }
        & $script:Script -Root $root | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'fails a client copied from the template and lists every value left to fill in' {
        $root = Get-TestRepo
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        foreach ($path in 'tenantId', 'protectedIdentities.groupId', 'approvals.approverGroupId',
            'deployment.sentinelWorkspaceResourceId', 'deployment.responderAppClientId', 'deployment.teamsTeamId',
            'deployment.teamsChannelId', 'deployment.breakGlassAccounts[0]', 'allowlist.domains[0]',
            'noiseReduction.knownBenign[0].owner') {
            $out | Should -Match ([regex]::Escape("$path = "))
        }
    }

    It 'fails on a single leftover <Kind>' -ForEach @(
        @{ Kind = 'zero GUID'; Section = 'approvals'; Key = 'approverGroupId'; Value = '00000000-0000-0000-0000-000000000000' }
        @{ Kind = 'contoso UPN'; Section = 'deployment'; Key = 'breakGlassAccounts'; Value = @('breakglass01@contoso.com') }
        @{ Kind = 'REPLACE marker'; Section = 'deployment'; Key = 'teamsChannelId'; Value = '19:replace-me@thread.tacv2' }
        @{ Kind = 'on-call address'; Section = 'deployment'; Key = 'alertEmailAddresses'; Value = @('REPLACE-oncall@msp.example') }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c[$Section][$Key] = $Value }
        & $script:Script -Root $root | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails a client config with no deployment block' {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.Remove('deployment') }
        & $script:Script -Root $root | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails a malformed Teams channel ID' {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.deployment.teamsChannelId = 'general' }
        & $script:Script -Root $root | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'address range <Range> in <Section>: exit <Exit>' -ForEach @(
        @{ Section = 'allowlist'; Key = 'ipRanges'; Range = '10.0.0'; Exit = 1 }
        @{ Section = 'allowlist'; Key = 'ipRanges'; Range = '10.0.0.0/33'; Exit = 1 }
        @{ Section = 'allowlist'; Key = 'ipRanges'; Range = '10.300.0.1'; Exit = 1 }
        @{ Section = 'allowlist'; Key = 'ipRanges'; Range = '010.0.0.1'; Exit = 1 }
        @{ Section = 'enrichment'; Key = 'vpnRanges'; Range = '2001:db8::/129'; Exit = 1 }
        @{ Section = 'allowlist'; Key = 'ipRanges'; Range = '203.0.113.10'; Exit = 0 }
        @{ Section = 'enrichment'; Key = 'vpnRanges'; Range = '10.8.0.1/16'; Exit = 0 }
        @{ Section = 'enrichment'; Key = 'vpnRanges'; Range = '2001:db8::/32'; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c[$Section][$Key] = @('192.0.2.0/24', $Range) }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match ([regex]::Escape("$Section.$Key`: '$Range' isn't an address")) }
    }

    It '<Section>.<Key> = <Value>: exit <Exit>' -ForEach @(
        @{ Section = 'allowlist'; Key = 'domains'; Value = @('*.acme.com.au'); Exit = 1 }
        @{ Section = 'allowlist'; Key = 'domains'; Value = @('https://acme.com.au/'); Exit = 1 }
        @{ Section = 'allowlist'; Key = 'domains'; Value = @('acme.com.au', '.partner.example', 'xn--mnchen-3ya.example', 'corp'); Exit = 0 }
        @{ Section = 'approvals'; Key = 'defaultTimeout'; Value = '24:00:00'; Exit = 1 }
        @{ Section = 'approvals'; Key = 'highSeverityTimeout'; Value = '00:60:00'; Exit = 1 }
        @{ Section = 'phishing'; Key = 'copySearchWindow'; Value = '1.24:00:00'; Exit = 1 }
        @{ Section = 'approvals'; Key = 'defaultTimeout'; Value = '1.00:00:00'; Exit = 0 }
        @{ Section = 'approvals'; Key = 'defaultTimeout'; Value = '23:59:59'; Exit = 0 }
        @{ Section = 'onCall'; Key = 'emailTo'; Value = @('soc'); Exit = 1 }
        @{ Section = 'onCall'; Key = 'emailTo'; Value = @('<soc@msp.com.au>'); Exit = 1 }
        @{ Section = 'onCall'; Key = 'emailTo'; Value = @('soc@msp.com.au.'); Exit = 1 }
        @{ Section = 'report'; Key = 'emailTo'; Value = @('soc;boss@msp.com.au'); Exit = 1 }
        @{ Section = 'onCall'; Key = 'emailTo'; Value = @("o'neil+soc@msp.com.au"); Exit = 0 }
        @{ Section = 'deployment'; Key = 'breakGlassAccounts'; Value = @('breakglass01'); Exit = 1 }
        @{ Section = 'deployment'; Key = 'breakGlassAccounts'; Value = @('6a1c3b2e-1d4f-4c55-9d3a-2b7e8f9a0c11'); Exit = 0 }
        @{ Section = 'businessHours'; Key = 'timeZone'; Value = 'Australia/Sydny'; Exit = 1 }
        @{ Section = 'businessHours'; Key = 'timeZone'; Value = 'Australia/Sydney'; Exit = 0 }
        @{ Section = 'businessHours'; Key = 'start'; Value = '18:00'; Exit = 1 }
        @{ Section = 'report'; Key = 'schedule'; Value = '0 0 25 * * 0'; Exit = 1 }
        @{ Section = 'report'; Key = 'schedule'; Value = '0 0 22 0 * *'; Exit = 1 }
        @{ Section = 'report'; Key = 'schedule'; Value = '0 */30 8-18 1,15 JAN-Mar Mon'; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c[$Section][$Key] = $Value }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match "$Section[.:]" }
    }

    It '<Tier> network of <Space>: exit <Exit>' -ForEach @(
        @{ Tier = 'standard'; Space = '10.250.0.0/24'; Exit = 0 }
        @{ Tier = 'standard'; Space = '10.250.0.0/25'; Exit = 1 }
        @{ Tier = 'standard'; Space = '10.250.0.5/24'; Exit = 1 }
        @{ Tier = 'standard'; Space = '10.300.0.0/24'; Exit = 1 }
        @{ Tier = 'strict'; Space = '10.250.0.0/24'; Exit = 1 }
        @{ Tier = 'strict'; Space = '10.250.0.0/23'; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.network.tier = $Tier; $c.network.addressSpace = $Space }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match 'network.addressSpace: ' }
    }

    It 'public endpoints with testTenant <Test>: exit <Exit>' -ForEach @(
        @{ Test = $null; Exit = 1 }
        @{ Test = $false; Exit = 1 }
        @{ Test = $true; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.network.tier = 'none'; $c.network.addressSpace = '10.250.0.0/28'; if ($null -ne $Test) { $c.network.testTenant = $Test } }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match 'network.tier: none leaves' }
    }

    It 'refuses a pasted <Name> in <Section>.<Key>' -ForEach @(
        @{ Name = 'zero-width space'; Section = 'protectedIdentities'; Key = 'upnPatterns'; Value = @("ceo@acme.com.au$([char]0x200B)") }
        @{ Name = 'no-break space'; Section = 'protectedDevices'; Key = 'devices'; Value = @("dc01$([char]0xA0)") }
        @{ Name = 'byte order mark'; Section = 'allowlist'; Key = 'domains'; Value = @("$([char]0xFEFF)acme.com.au") }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c[$Section][$Key] = $Value }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match ([regex]::Escape("$Section.$Key[0]: ") + '.*invisible character')
    }

    It 'known-benign rule with <Name> <Date>: exit <Exit>' -ForEach @(
        @{ Name = 'reviewBy'; Date = '2027-02-30'; Exit = 1 }
        @{ Name = 'dryRunUntil'; Date = '2027-13-01T00:00:00Z'; Exit = 1 }
        @{ Name = 'reviewBy'; Date = '2028-02-29'; Exit = 0 }
        @{ Name = 'dryRunUntil'; Date = '2027-03-01T09:00:00+10:00'; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.noiseReduction.knownBenign[0][$Name] = $Date }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match "$Name '.*' isn't a date" }
    }

    It 'known-benign rule with <What>: exit <Exit>' -ForEach @(
        @{ What = 'the old titlePattern'; Exit = 0; Change = { param($r) $r.titlePattern = $r.alertNamePattern; $r.Remove('alertNamePattern') }; Say = '' }
        @{ What = 'both names'; Exit = 1; Change = { param($r) $r.titlePattern = 'Nessus*' }; Say = 'Remove titlePattern' }
        @{ What = 'neither'; Exit = 1; Change = { param($r) $r.Remove('alertNamePattern') }; Say = 'needs an alertNamePattern' }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; & $Change $c.noiseReduction.knownBenign[0] }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        $out | Should -Match $Say
    }

    It 'fails when the folder and client name differ' {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c; $c.client = 'other' }
        & $script:Script -Root $root | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'checks release.json: <What>' -ForEach @(
        @{ What = 'a good one'; Json = '{ "updates": { "automatic": true }, "environments": { "pilot": { "version": "v1.0.0" }, "prod": { "version": "", "follows": "pilot" } } }'; Exit = 0 }
        @{ What = 'a bad version'; Json = '{ "updates": { "automatic": true }, "environments": { "prod": { "version": "latest" } } }'; Exit = 1 }
        @{ What = 'a typo'; Json = '{ "updates": { "automatic": true, "alow": "patch" }, "environments": { "prod": { "version": "" } } }'; Exit = 1 }
        @{ What = 'following an environment it does not have'; Json = '{ "updates": { "automatic": true }, "environments": { "prod": { "version": "", "follows": "pilot" } } }'; Exit = 1 }
        @{ What = 'a follows cycle between environments'; Json = '{ "updates": { "automatic": true }, "environments": { "pilot": { "version": "", "follows": "prod" }, "prod": { "version": "", "follows": "pilot" } } }'; Exit = 1 }
        @{ What = 'a version for an environment with no parameters'; Json = '{ "updates": { "automatic": true }, "environments": { "dev": { "version": "v1.0.0" } } }'; Exit = 1 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c }
        Copy-Item (Join-Path $script:RepoRoot 'clients/_template/params.*.bicepparam') (Join-Path $root 'clients/acme')
        Set-Content (Join-Path $root 'clients/acme/release.json') $Json
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        # A failure always comes with a reason, even when Test-Json gives none (PowerShell 7.6).
        if ($Exit -ne 0) { $out | Should -Match '(?m)^FAIL .*release\.json\s+\S' }
    }

    It 'two environments, incidents to "<Owner>"<Dns>: exit <Exit>' -ForEach @(
        @{ Owner = ''; Dns = ''; Versions = 'v1.0.0', 'v1.0.0'; Exit = 1; Say = 'Say which one gets the incidents' }
        @{ Owner = 'prod'; Dns = ''; Versions = 'v1.0.0', 'v1.0.0'; Exit = 0; Say = '' }
        @{ Owner = 'pilot'; Dns = ''; Versions = 'v1.0.0', ''; Exit = 0; Say = '' }
        @{ Owner = ''; Dns = ''; Versions = 'v1.0.0', ''; Exit = 0; Say = '' }
        @{ Owner = 'prod'; Dns = ''; Versions = 'v1.0.0', ''; Exit = 1; Say = 'nothing would handle incidents' }
        @{ Owner = 'prod'; Dns = ' with central DNS'; Versions = 'v1.0.0', 'v1.0.0'; Exit = 1; Say = 'one scope for each set of zones' }
    ) {
        $root = Get-TestRepo -Edit {
            param($c)
            Complete-TestConfig $c
            if ($Owner) { $c.deployment.incidentsHandledBy = $Owner }
            if ($Dns) { $c.network.centralPrivateDnsResourceGroupId = '/subscriptions/9d4f6e5b-4a7c-4f88-8a6d-5e0b1c2d3f44/resourceGroups/rg-dns' }
        }
        Copy-Item (Join-Path $script:RepoRoot 'clients/_template/params.*.bicepparam') (Join-Path $root 'clients/acme')
        $release = @{ updates = @{ automatic = $true }; environments = [ordered]@{ pilot = @{ version = $Versions[0] }; prod = @{ version = $Versions[1]; follows = 'pilot' } } }
        Set-Content (Join-Path $root 'clients/acme/release.json') (ConvertTo-Json $release -Depth 5)
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        $out | Should -Match $Say
    }

    It 'a client whose production runs <Runs>, <What>: exit <Exit>' -ForEach @(
        @{ Runs = 'v1.0.0'; What = 'with that release''s files'; OnCall = $false; From = 'v1.0.0'; Exit = 0; Says = '' }
        @{ Runs = 'v1.0.0'; What = 'with a parameter file it does not know'; OnCall = $false; From = 'v2.0.0'; Exit = 1; Says = 'params.prod.bicepparam sets handlesIncidents, which v1.0.0 doesn''t know' }
        @{ Runs = 'v1.0.0'; What = 'with a setting it does not know'; OnCall = $true; From = 'v1.0.0'; Exit = 1; Says = 'prod runs v1.0.0, which doesn''t know onCall' }
        @{ Runs = 'v2.0.0'; What = 'with an older parameter file'; OnCall = $true; From = 'v1.0.0'; Exit = 1; Says = 'doesn''t read handlesIncidents.*git show v2.0.0:clients/_template/params.prod.bicepparam' }
        @{ Runs = 'v2.0.0'; What = 'with that release''s files'; OnCall = $true; From = 'v2.0.0'; Exit = 0; Says = '' }
        # Not fetched, or made elsewhere: compared with today's files, as for a client without a release.json.
        @{ Runs = 'v9.9.9'; What = 'a release that is not here'; OnCall = $true; From = 'v2.0.0'; Exit = 0; Says = '' }
    ) {
        $config = Get-Content (Join-Path $script:RepoRoot 'clients/_template/soar.config.json') -Raw | ConvertFrom-Json -AsHashtable
        $config.client = 'acme'
        Complete-TestConfig $config
        if (-not $OnCall) { $config.Remove('onCall') }
        $root = Join-Path $TestDrive ([guid]::NewGuid())
        New-ReleasedRepo -Path $root -Config $config -Versions @{ prod = $From }
        $release = Join-Path $root 'clients/acme/release.json'
        (Get-Content $release -Raw).Replace($From, $Runs) | Set-Content $release
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit -Because $out
        if ($Says) { $out | Should -Match $Says }
    }

    It 'parameter file <What>: exit <Exit>' -ForEach @(
        @{ What = 'as in the template'; Without = $null; Known = $true; Exit = 0 }
        # Both environments would handle every incident, whatever incidentsHandledBy says.
        @{ What = 'without handlesIncidents'; Without = 'handlesIncidents'; Known = $true; Exit = 1 }
        @{ What = 'without a line that reads no setting'; Without = 'runnerRepoUrl'; Known = $true; Exit = 0 }
        @{ What = 'without what this release does not know yet'; Without = 'handlesIncidents'; Known = $false; Exit = 0 }
    ) {
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c }
        $null = New-Item -ItemType Directory -Force (Join-Path $root 'infra'), (Join-Path $root 'clients/_template')
        Copy-Item (Join-Path $script:RepoRoot 'clients/_template/params.*.bicepparam') (Join-Path $root 'clients/_template')
        $bicep = Get-Content (Join-Path $script:RepoRoot 'infra/main.bicep')
        Set-Content (Join-Path $root 'infra/main.bicep') ($Known ? $bicep : ($bicep | Where-Object { $_ -notmatch "^param $Without\b" }))
        foreach ($name in 'params.pilot.bicepparam', 'params.prod.bicepparam') {
            Get-Content (Join-Path $script:RepoRoot "clients/_template/$name") | Where-Object { -not $Without -or $_ -notmatch "^param $Without\b" } | Set-Content (Join-Path $root "clients/acme/$name")
        }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be $Exit
        if ($Exit) { $out | Should -Match "params.pilot.bicepparam is from an older template and doesn't read handlesIncidents" }
    }

    It 'fails closed when Test-Json says no without saying why' {
        Mock Test-Json { $false }
        $root = Get-TestRepo -Edit { param($c) Complete-TestConfig $c }
        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match "doesn't match schemas/soar\.config\.schema\.json"
    }

    It 'rejects secret-shaped values in soar.config.json (including deployment, PEM keys, and echoed fields) and release.json without printing the value' {
        $token = 'ghp_' + ('A' * 36)
        $sas = 'api://soar-responder-acme?sig=supersecretvalue123'
        $pem = "-----BEGIN PRIVATE KEY-----`nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestsecretbody`n-----END PRIVATE KEY-----"
        $root = Get-TestRepo -Edit {
            param($c)
            Complete-TestConfig $c
            $c.protectedDevices.devices = @($pem)
            $c.deployment.responderAppIdUri = $sas
            $c.deployment.breakGlassAccounts = @($token)
        }
        $release = @{
            updates      = @{ automatic = $true; pause = "hold $token" }
            environments = @{ prod = @{ version = '' } }
        }
        Set-Content (Join-Path $root 'clients/acme/release.json') (ConvertTo-Json $release -Depth 5)

        $out = & $script:Script -Root $root -Client acme 6>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'protectedDevices\.devices\[0\] looks like a private key'
        $out | Should -Match 'deployment\.responderAppIdUri looks like a SAS signature'
        $out | Should -Match 'deployment\.breakGlassAccounts\[0\] looks like a GitHub token'
        $out | Should -Match 'updates\.pause looks like a GitHub token'
        $out | Should -Not -Match 'supersecretvalue123'
        $out | Should -Not -Match 'testsecretbody'
        $out | Should -Not -Match ([regex]::Escape($token))
    }
}
