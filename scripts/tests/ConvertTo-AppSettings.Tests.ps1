BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'ConvertTo-AppSettings.ps1'

    function Convert-Json {
        param([string] $Json, [hashtable] $Options = @{})
        $path = Join-Path $TestDrive "cfg-$([guid]::NewGuid()).json"
        Set-Content -LiteralPath $path -Value $Json
        & $script:Script -ConfigPath $path @Options
    }
}

Describe 'ConvertTo-AppSettings' {
    It 'flattens nested objects with __ and keeps property names as written' {
        $s = Convert-Json '{"mode":"DryRun","protectedIdentities":{"groupId":"g1"},"fanOut":{"maxUsers":5}}'
        $s['Soar__mode'] | Should -BeExactly 'DryRun'
        $s['Soar__protectedIdentities__groupId'] | Should -BeExactly 'g1'
        $s['Soar__fanOut__maxUsers'] | Should -BeExactly '5'
    }

    It 'leaves out JSON playbooks, which are published separately' {
        $s = Convert-Json '{"mode":"DryRun","playbooks":{"token-theft":"Enforce"}}'
        @($s.Keys) | Should -Be @('Soar__mode')
    }

    It 'indexes arrays from 0' {
        $s = Convert-Json '{"allowlist":{"domains":["a.example","b.example"]}}'
        $s['Soar__allowlist__domains__0'] | Should -BeExactly 'a.example'
        $s['Soar__allowlist__domains__1'] | Should -BeExactly 'b.example'
    }

    It 'flattens arrays of objects, including nested arrays inside them' {
        $s = Convert-Json '{"noiseReduction":{"knownBenign":[{"name":"scanner","hosts":["h1","h2"]},{"name":"backup","match":{"field":"title"}}]}}'
        $s['Soar__noiseReduction__knownBenign__0__name'] | Should -BeExactly 'scanner'
        $s['Soar__noiseReduction__knownBenign__0__hosts__1'] | Should -BeExactly 'h2'
        $s['Soar__noiseReduction__knownBenign__1__match__field'] | Should -BeExactly 'title'
    }

    It 'flattens arrays of arrays' {
        $s = Convert-Json '{"grid":[[1,2],[3]]}'
        $s['Soar__grid__0__1'] | Should -BeExactly '2'
        $s['Soar__grid__1__0'] | Should -BeExactly '3'
    }

    It 'writes booleans as lower-case true/false' {
        $s = Convert-Json '{"actions":{"IsolateDevice":{"enabled":false},"DisableUser":{"enabled":true}}}'
        $s['Soar__actions__IsolateDevice__enabled'] | Should -BeExactly 'false'
        $s['Soar__actions__DisableUser__enabled'] | Should -BeExactly 'true'
    }

    It 'writes numbers in invariant culture whatever the current culture' {
        $previous = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::GetCultureInfo('de-DE')
            $s = Convert-Json '{"x":{"ratio":1.5,"big":12345678901,"neg":-3,"exp":1e-7}}'
        }
        finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $previous }
        $s['Soar__x__ratio'] | Should -BeExactly '1.5'
        $s['Soar__x__big'] | Should -BeExactly '12345678901'
        $s['Soar__x__neg'] | Should -BeExactly '-3'
        $s['Soar__x__exp'] | Should -Match '^1(\.0+)?E-0*7$'
    }

    It 'skips nulls, empty arrays and empty objects so app defaults apply' {
        $s = Convert-Json '{"a":null,"b":[],"c":{},"d":{"e":null,"f":"kept"}}'
        $s.Keys | Should -Be @('Soar__d__f')
    }

    It 'keeps strings that look like dates exactly as written' {
        $s = Convert-Json '{"noiseReduction":{"knownBenign":[{"addedOn":"2026-11-17","at":"2026-11-17T01:00:00Z"}]}}'
        $s['Soar__noiseReduction__knownBenign__0__addedOn'] | Should -BeExactly '2026-11-17'
        $s['Soar__noiseReduction__knownBenign__0__at'] | Should -BeExactly '2026-11-17T01:00:00Z'
    }

    It 'excludes $schema, client, network and deployment by default' {
        $s = Convert-Json '{"$schema":"x","client":"c","network":{"tier":"strict"},"deployment":{"teamsTeamId":"t"},"mode":"Off"}'
        $s.Keys | Should -Be @('Soar__mode')
    }

    It 'is generic: an unknown new section is flattened without code changes' {
        $s = Convert-Json '{"brandNewSection":{"someSetting":"v","list":[{"deep":{"deeper":true}}]}}'
        $s['Soar__brandNewSection__someSetting'] | Should -BeExactly 'v'
        $s['Soar__brandNewSection__list__0__deep__deeper'] | Should -BeExactly 'true'
    }

    It 'sorts settings by name' {
        $s = Convert-Json '{"z":"1","a":"2","m":{"b":"3","a":"4"}}'
        $s.Keys | Should -Be @('Soar__a', 'Soar__m__a', 'Soar__m__b', 'Soar__z')
    }

    It 'emits a flat JSON object of strings with -AsJson' {
        $json = Convert-Json '{"mode":"Enforce","fanOut":{"maxUsers":5},"flags":[true]}' -Options @{ AsJson = $true }
        $obj = $json | ConvertFrom-Json -AsHashtable
        $obj['Soar__mode'] | Should -BeExactly 'Enforce'
        $obj['Soar__fanOut__maxUsers'] | Should -BeOfType [string]
        $obj['Soar__flags__0'] | Should -BeExactly 'true'
    }

    It 'resolves -Client to the client folder under -Root' {
        $root = Join-Path $TestDrive 'repo'
        New-Item -ItemType Directory -Path (Join-Path $root 'clients/acme') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'clients/acme/soar.config.json') -Value '{"mode":"Off"}'
        $s = & $script:Script -Client acme -Root $root
        $s['Soar__mode'] | Should -BeExactly 'Off'
    }

    It 'flattens the kit template without error and never emits client, network or deployment settings' {
        $s = & $script:Script -ConfigPath (Join-Path $script:RepoRoot 'clients/_template/soar.config.json')
        $s['Soar__mode'] | Should -Not -BeNullOrEmpty
        @($s.Keys | Where-Object { $_ -match '^Soar__(client|network|deployment)(__|$)' }) | Should -BeNullOrEmpty
    }

    Context 'secret-looking keys and values' {
        It 'refuses <Key>' -ForEach @(
            @{ Key = 'password' }
            @{ Key = 'adminPassword' }
            @{ Key = 'clientSecret' }
            @{ Key = 'apiKey' }
            @{ Key = 'API_KEY' }
            @{ Key = 'accessToken' }
            @{ Key = 'sasToken' }
            @{ Key = 'storageConnectionString' }
            @{ Key = 'credentials' }
            @{ Key = 'tiProviderKeys' }
        ) {
            $json = @{ integrations = @{ $Key = 'not-really-a-secret' } } | ConvertTo-Json -Depth 4
            { Convert-Json $json } | Should -Throw "*integrations__$Key*looks like a secret*"
        }

        It 'never echoes the refused value' {
            $err = $null
            try { Convert-Json '{"x":{"apiKey":"SuperSecretValue123"}}' } catch { $err = $_ }
            "$err" | Should -Not -Match 'SuperSecretValue123'
        }

        It 'refuses secrets inside arrays under a secret-looking key' {
            { Convert-Json '{"x":{"apiKeys":["abc"]}}' } | Should -Throw '*looks like a secret*'
        }

        It 'allows <Key> (an ID or setting, not a secret)' -ForEach @(
            @{ Key = 'keyVaultName' }
            @{ Key = 'keyVaultUri' }
            @{ Key = 'tokenLifetimeMinutes' }
            @{ Key = 'monkey' }
            @{ Key = 'keyboardLayout' }
            @{ Key = 'secretaryEmail' }
            @{ Key = 'tokenAudience' }
        ) {
            $json = @{ x = @{ $Key = 'value' } } | ConvertTo-Json -Depth 4
            (Convert-Json $json)["Soar__x__$Key"] | Should -BeExactly 'value'
        }

        It 'allows booleans and numbers under secret-sounding keys' {
            $s = Convert-Json '{"phishing":{"forcePasswordChangeWithoutRiskPolicy":true,"passwordResetDelayMinutes":5}}'
            $s['Soar__phishing__forcePasswordChangeWithoutRiskPolicy'] | Should -BeExactly 'true'
            $s['Soar__phishing__passwordResetDelayMinutes'] | Should -BeExactly '5'
        }

        It 'allows a Key Vault reference under a secret-looking key' {
            $s = Convert-Json '{"ti":{"apiKey":"@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/ti-key/)","token":"@Microsoft.KeyVault(VaultName=kv;SecretName=tok)"}}'
            $s['Soar__ti__apiKey'] | Should -Match '^@Microsoft\.KeyVault'
            $s['Soar__ti__token'] | Should -Match '^@Microsoft\.KeyVault'
        }

        It 'refuses malformed Key Vault references that hide plaintext values' {
            { Convert-Json '{"ti":{"apiKey":"@Microsoft.KeyVault(not-a-real-reference)"}}' } | Should -Throw '*looks like a secret*'
            { Convert-Json '{"ti":{"url":"@Microsoft.KeyVault(https://evil.example/x?sig=abc)"}}' } | Should -Throw '*looks like a SAS signature*'
        }

        It 'refuses a value that looks like <Kind> under an innocent key' -ForEach @(
            @{ Kind = 'a JWT'; Value = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2ln' }
            @{ Kind = 'a SAS signature'; Value = 'https://x.blob.core.windows.net/c?sv=2022&sig=abc%3D' }
            @{ Kind = 'a storage or bus key'; Value = 'DefaultEndpointsProtocol=https;AccountName=x;AccountKey=abc==' }
            @{ Kind = 'a private key'; Value = '-----BEGIN RSA PRIVATE KEY-----' }
            @{ Kind = 'an Entra client secret'; Value = 'abc8Q~abcdefghijklmnopqrstuvwxyz0123456' }
            @{ Kind = 'a GitHub token'; Value = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789' }
        ) {
            $json = @{ x = @{ url = $Value } } | ConvertTo-Json -Depth 4
            { Convert-Json $json } | Should -Throw "*looks like $Kind*"
        }
    }

    Context 'invalid input' {
        It 'refuses a key containing __' {
            { Convert-Json '{"a__b":"x"}' } | Should -Throw "*can't be an app setting name*"
        }

        It 'refuses keys that collide when case is ignored' {
            { Convert-Json '{"x":{"Mode":"a","mode":"b"}}' } | Should -Throw '*Duplicate app setting*'
        }

        It 'refuses a file that is not a JSON object' {
            { Convert-Json '[1,2]' } | Should -Throw '*must contain a JSON object*'
        }

        It 'fails when the file is missing' {
            { & $script:Script -ConfigPath (Join-Path $TestDrive 'nope.json') } | Should -Throw '*Config not found*'
        }
    }
}

AfterAll { Remove-SoarTestGlobal }
