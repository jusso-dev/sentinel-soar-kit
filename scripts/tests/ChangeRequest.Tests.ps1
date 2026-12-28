[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helpers; files in TestDrive.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Set = Join-Path $script:ScriptsRoot 'Set-SoarConfig.ps1'
    $script:Read = Join-Path $script:ScriptsRoot 'Read-ChangeRequest.ps1'

    function New-Root {
        $root = Join-Path $TestDrive "c-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path "$root/clients/acme", "$root/schemas" -Force
        Copy-Item (Join-Path $script:RepoRoot 'clients/_template/soar.config.json') "$root/clients/acme/soar.config.json"
        Copy-Item (Join-Path $script:RepoRoot 'schemas/soar.config.schema.json') "$root/schemas/"
        Copy-Item (Join-Path $script:RepoRoot 'playbooks') "$root/playbooks" -Recurse
        return $root
    }

    function Get-Config { param([string] $Root) Get-Content "$Root/clients/acme/soar.config.json" -Raw | ConvertFrom-Json -AsHashtable }

    function New-Body {
        param([string] $Change = 'Never block a domain', [string] $Value = 'partner.example', [string] $Mode = 'Not needed', [string] $Owner = '_No response_', [string] $Why = 'Because')
        "### Client`n`nacme`n`n### What do you want to change?`n`n$Change`n`n### Value`n`n$Value`n`n### Mode`n`n$Mode`n`n### Owner`n`n$Owner`n`n### Why?`n`n$Why`n"
    }
}

Describe 'Set-SoarConfig' {
    BeforeEach { $script:Root = New-Root }

    It 'switches a playbook on, changing only that' {
        $before = @(Get-Content "$script:Root/clients/acme/soar.config.json")
        $result = & $script:Set -Client acme -Change playbook -Value ransomware -Mode DryRun -Root $script:Root
        $result.Changed | Should -BeTrue
        (Get-Config $script:Root).playbooks.ransomware | Should -Be 'DryRun'
        $diff = @(Compare-Object $before @(Get-Content "$script:Root/clients/acme/soar.config.json"))
        @($diff | Where-Object SideIndicator -EQ '<=').Count | Should -Be 0
        $diff.InputObject | Should -Contain '    "ransomware": "DryRun"'
    }

    It 'says so when there is nothing to do, and leaves the file alone' {
        $null = & $script:Set -Client acme -Change playbook -Value ransomware -Mode DryRun -Root $script:Root
        $before = Get-Content "$script:Root/clients/acme/soar.config.json" -Raw
        (& $script:Set -Client acme -Change playbook -Value ransomware -Mode DryRun -Root $script:Root).Changed | Should -BeFalse
        Get-Content "$script:Root/clients/acme/soar.config.json" -Raw | Should -BeExactly $before
    }

    It 'makes the change <Change>' -ForEach @(
        @{ Change = 'mode'; Extra = @{ Mode = 'ApprovalOnly' }; Check = { param($c) $c.mode -eq 'ApprovalOnly' } }
        @{ Change = 'allow-domain'; Extra = @{ Value = 'Partner.Example' }; Check = { param($c) $c.allowlist.domains -contains 'partner.example' } }
        @{ Change = 'allow-ip'; Extra = @{ Value = '203.0.113.0/24' }; Check = { param($c) $c.allowlist.ipRanges -contains '203.0.113.0/24' } }
        @{ Change = 'allow-file'; Extra = @{ Value = 'A' * 64 }; Check = { param($c) $c.allowlist.fileHashes -contains ('a' * 64) } }
        @{ Change = 'allow-domain'; Extra = @{ Value = 'partner.azurewebsites.net' }; Check = { param($c) $c.allowlist.domains -contains 'partner.azurewebsites.net' } }
        @{ Change = 'protect-user'; Extra = @{ Value = 'al@contoso.com' }; Check = { param($c) $c.protectedIdentities.upnPatterns -contains 'al@contoso.com' } }
        @{ Change = 'protect-user'; Extra = @{ Value = 'svc-*@contoso.com' }; Check = { param($c) $c.protectedIdentities.upnPatterns -contains 'svc-*@contoso.com' } }
        @{ Change = 'protect-device'; Extra = @{ Value = 'erp01.corp.contoso.com' }; Check = { param($c) $c.protectedDevices.devices -contains 'erp01.corp.contoso.com' } }
        @{ Change = 'known-benign'; Extra = @{ Value = 'Backup job on *'; Owner = 'it@contoso.com' }; Check = { param($c) $r = $c.noiseReduction.knownBenign[-1]; $r.alertNamePattern -eq 'Backup job on *' -and $r.owner -eq 'it@contoso.com' -and $r.reviewBy } }
    ) {
        (& $script:Set -Client acme -Change $Change @Extra -Root $script:Root).Changed | Should -BeTrue
        & $Check (Get-Config $script:Root) | Should -BeTrue
    }

    It 'drops characters nobody sees from what was pasted' {
        $zero = [char]0x200B
        (& $script:Set -Client acme -Change protect-user -Value "$([char]0xFEFF)cfo@contoso.com$zero$([char]0xA0)" -Root $script:Root).Changed | Should -BeTrue
        (Get-Config $script:Root).protectedIdentities.upnPatterns | Should -Contain 'cfo@contoso.com'
        (& $script:Set -Client acme -Change known-benign -Value "Backup$([char]0xA0)job on *" -Owner "it@contoso.com$zero" -Root $script:Root).Changed | Should -BeTrue
        $rule = (Get-Config $script:Root).noiseReduction.knownBenign[-1]
        $rule.alertNamePattern | Should -BeExactly 'Backup job on *'
        $rule.owner | Should -BeExactly 'it@contoso.com'
    }

    It 'refuses <Change> <Value>' -ForEach @(
        @{ Change = 'allow-domain'; Value = 'com' }
        @{ Change = 'allow-domain'; Value = 'com.au' }
        @{ Change = 'allow-domain'; Value = '*.example.com' }
        @{ Change = 'allow-domain'; Value = (('a' * 60 + '.') * 4 + 'example.com') }
        @{ Change = 'allow-ip'; Value = '0.0.0.0/0' }
        @{ Change = 'allow-ip'; Value = '10.0.0.0/8' }
        @{ Change = 'allow-ip'; Value = '::/0' }
        @{ Change = 'allow-ip'; Value = '::ffff:0.0.0.0/96' }
        @{ Change = 'allow-ip'; Value = '::ffff:10.0.0.0/104' }
        @{ Change = 'allow-ip'; Value = '::ffff:0:0/96' }
        @{ Change = 'allow-ip'; Value = '010.0.0.1/24' }
        @{ Change = 'allow-ip'; Value = '1.2.3.4/33' }
        @{ Change = 'allow-ip'; Value = '203.0.113.0/24/32' }
        @{ Change = 'allow-ip'; Value = '12345' }
        @{ Change = 'allow-ip'; Value = '10.1.2/24' }
        @{ Change = 'allow-ip'; Value = 'example.com' }
        @{ Change = 'allow-file'; Value = 'abc' }
        @{ Change = 'protect-user'; Value = '*@*' }
        @{ Change = 'protect-user'; Value = '*@contoso.com' }
        @{ Change = 'protect-user'; Value = 'a?*@contoso.com' }
        @{ Change = 'allow-domain'; Value = 'azurewebsites.net' }
        @{ Change = 'allow-domain'; Value = 'GitHub.io' }
        @{ Change = 'protect-device'; Value = '../x' }
        @{ Change = 'known-benign'; Value = '*' }
        @{ Change = 'known-benign'; Value = '*malware*' }
        @{ Change = 'known-benign'; Value = ('Backup job ' + ('x' * 300)) }
        @{ Change = 'playbook'; Value = 'nope' }
        @{ Change = 'playbook'; Value = '../clients/acme/soar.config' }
        @{ Change = 'playbook'; Value = 'catalog' }
    ) {
        $before = Get-Content "$script:Root/clients/acme/soar.config.json" -Raw
        { & $script:Set -Client acme -Change $Change -Value $Value -Mode DryRun -Owner a@contoso.com -Root $script:Root } | Should -Throw
        Get-Content "$script:Root/clients/acme/soar.config.json" -Raw | Should -BeExactly $before
    }

    It 'trims owner whitespace on known-benign and accepts narrow IPv4-mapped IPv6 ranges' {
        (& $script:Set -Client acme -Change known-benign -Value 'Nightly scanner *' -Owner '  secops@contoso.com  ' -Root $script:Root).Changed | Should -BeTrue
        (Get-Config $script:Root).noiseReduction.knownBenign[-1].owner | Should -Be 'secops@contoso.com'
        (& $script:Set -Client acme -Change allow-ip -Value '::ffff:203.0.113.0/120' -Root $script:Root).Changed | Should -BeTrue
        (Get-Config $script:Root).allowlist.ipRanges | Should -Contain '::ffff:203.0.113.0/120'
    }

    It 'needs an owner for a known-benign rule, a mode for a playbook, and a real client' {
        { & $script:Set -Client acme -Change known-benign -Value 'Backup job on *' -Root $script:Root } | Should -Throw '*owner*'
        { & $script:Set -Client acme -Change playbook -Value ransomware -Root $script:Root } | Should -Throw '*mode*'
        { & $script:Set -Client nobody -Change mode -Mode Off -Root $script:Root } | Should -Throw "*no client*"
    }
}

Describe 'Read-ChangeRequest' {
    It 'reads a filled-in form' {
        $p = & $script:Read -Body (New-Body)
        $p.Client | Should -Be 'acme'
        $p.Change | Should -Be 'allow-domain'
        $p.Value | Should -Be 'partner.example'
        $p.ContainsKey('Mode') | Should -BeFalse
        $p.ContainsKey('Owner') | Should -BeFalse
    }

    It 'takes the mode from the start of the choice' {
        (& $script:Read -Body (New-Body -Change 'Change how a playbook runs' -Value ransomware -Mode 'DryRun: only say what it would do')).Mode | Should -Be 'DryRun'
    }

    It 'can''t be overridden by headings pasted into a later box' {
        $p = & $script:Read -Body (New-Body -Why "ok`n`n### Client`n`nother`n`n### Value`n`nevil.example")
        $p.Client | Should -Be 'acme'
        $p.Value | Should -Be 'partner.example'
    }

    It 'refuses something that isn''t the form' {
        { & $script:Read -Body 'please turn it off' } | Should -Throw '*SOAR change form*'
        { & $script:Read -Body (New-Body -Change 'Delete everything') } | Should -Throw "*isn't a change*"
        { & $script:Read -Body (New-Body -Value "a`nb") } | Should -Throw '*one line*'
        { & $script:Read -Body (New-Body -Owner "a@contoso.com`nsecond line") } | Should -Throw '*one line*'
        { & $script:Read -Body (New-Body -Mode "DryRun`nsecond line") } | Should -Throw '*one line*'
        { & $script:Read -Body ((New-Body).Replace("acme", '_No response_')) } | Should -Throw '*no client*'
        { & $script:Read -Body ((New-Body).Replace("acme", "acme`rsecond")) } | Should -Throw '*one line*'
    }

    It 'understands every choice and question on the issue form' {
        $form = Get-Content (Join-Path $script:RepoRoot '.github/ISSUE_TEMPLATE/soar-change.yml') -Raw
        foreach ($question in 'Client', 'What do you want to change?', 'Value', 'Mode', 'Owner') {
            $form | Should -Match "label: `"?$([regex]::Escape($question))"
        }
        $script = Get-Content $script:Read -Raw
        $choices = [regex]::Matches($script, "(?m)^    '((?:[^']|'')+)'\s+= '[a-z-]+'$") | ForEach-Object { $_.Groups[1].Value.Replace("''", "'") }
        @($choices).Count | Should -Be 8
        foreach ($choice in $choices) { $form | Should -Match "- $([regex]::Escape($choice))" }
        foreach ($mode in 'Off', 'DryRun', 'ApprovalOnly', 'Enforce') { $form | Should -Match "- `"?${mode}:" }
    }
}
