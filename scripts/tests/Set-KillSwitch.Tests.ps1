[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'Set-KillSwitch.ps1'
    $global:SoarTestSub = '44444444-4444-4444-4444-444444444444'

    # Returns the az calls that write, as one list (each item is that call's argument array).
    function Get-AzWrite {
        $writes = [System.Collections.Generic.List[object]]::new()
        foreach ($call in $global:SoarTestAzCalls) {
            if (($call[0] -eq 'functionapp' -and $call -contains 'set') -or
                ($call[0] -eq 'rest' -and $call -contains 'put') -or
                ($call[0] -eq 'logicapp' -and ($call[1] -in 'start', 'stop'))) { $writes.Add($call) }
        }
        return , $writes
    }
}

Describe 'Set-KillSwitch' {
    BeforeEach {
        $global:SoarTestAzCalls = [System.Collections.Generic.List[object]]::new()
        $global:SoarTestCurrentSetting = 'Enforce'
        $global:SoarTestSettingNames = @('Soar__mode', 'Soar__tenantId', 'Soar__actions__IsolateDevice__enabled', 'AzureWebJobsStorage__accountName')
        $global:SoarTestLogicAppState = 'Running'
        $global:SoarTestLive = @{}
        $global:SoarTestDeployments = [System.Collections.Generic.Queue[object]]::new()
        $global:SoarTestRules = @(
            @{ name = 'r1'; etag = '"e1"'; properties = @{ displayName = 'SOAR respond-user'; order = 1
                    triggeringLogic = @{ isEnabled = $true; triggersOn = 'Incidents'; triggersWhen = 'Created' }
                    actions = @(@{ order = 1; actionType = 'RunPlaybook'; actionConfiguration = @{ tenantId = $script:TenantId
                                logicAppResourceId = "/subscriptions/$global:SoarTestSub/resourceGroups/rg-soar-prod/providers/Microsoft.Web/sites/la-soar-contoso/workflows/respond-user" } }) } }
            @{ name = 'r2'; etag = '"e2"'; properties = @{ displayName = 'Other team rule'; order = 2
                    triggeringLogic = @{ isEnabled = $true; triggersOn = 'Incidents'; triggersWhen = 'Created' }
                    actions = @(@{ order = 1; actionType = 'RunPlaybook'; actionConfiguration = @{ tenantId = $script:TenantId
                                logicAppResourceId = "/subscriptions/$global:SoarTestSub/resourceGroups/rg-other/providers/Microsoft.Logic/workflows/other" } }) } }
            @{ name = 'r3'; etag = '"e3"'; properties = @{ displayName = 'SOAR notify (already off)'; order = 3
                    triggeringLogic = @{ isEnabled = $false; triggersOn = 'Incidents'; triggersWhen = 'Created' }
                    actions = @(@{ order = 1; actionType = 'RunPlaybook'; actionConfiguration = @{ tenantId = $script:TenantId
                                logicAppResourceId = "/subscriptions/$global:SoarTestSub/resourceGroups/rg-soar-prod/providers/Microsoft.Web/sites/la-soar-contoso/workflows/notify" } }) } }
        )

        Mock Write-Host {}
        Mock Start-Sleep {}
        Mock Invoke-SoarAzCli {
            $global:SoarTestAzCalls.Add(@($Arguments))
            switch ($Arguments[0]) {
                'account' { return $global:SoarTestSub }
                'functionapp' {
                    if ($Arguments -contains '[].name') { return $global:SoarTestSettingNames }
                    if ($Arguments -contains 'list' -and "$Arguments" -match '\{name:name') {
                        return @($global:SoarTestLive.GetEnumerator() | ForEach-Object { @{ name = $_.Key; value = $_.Value } })
                    }
                    if ($Arguments -contains 'list') { return $global:SoarTestCurrentSetting }
                    if ($Arguments -contains 'set') {
                        foreach ($pair in $Arguments | Where-Object { $_ -match '^(Soar__|SOAR_KILL_SWITCH)[^=]*=' }) {
                            $key, $val = $pair -split '=', 2
                            $global:SoarTestLive[$key] = $val
                        }
                    }
                    return $null
                }
                'deployment' {
                    # Each look takes one from the list: the deployments running at that moment. A script block runs first.
                    if ($global:SoarTestDeployments.Count -eq 0) { return $null }
                    $next = $global:SoarTestDeployments.Dequeue()
                    if ($next -is [scriptblock]) { & $next; return 'soar-contoso-prod-1.0.0-1' }
                    return $next
                }
                'logicapp' {
                    if ($Arguments[1] -eq 'show') { return $global:SoarTestLogicAppState }
                    return $null
                }
                'rest' {
                    if ($Arguments -contains 'get') { return @{ value = (Copy-Plain $global:SoarTestRules) } }
                    return $null
                }
            }
        }
        $script:Fn = @{ Client = 'contoso'; ResourceGroup = 'rg-soar-prod'; FunctionAppName = 'func-soar-contoso'; Confirm = $false }
    }

    Context 'AppSetting level' {
        It 'sets the mode, matching the casing of the deployed setting' {
            $result = & $script:Script @script:Fn -Mode Off
            $set = Get-AzWrite
            $set.Count | Should -Be 1
            $set[0] | Should -Contain 'Soar__mode=Off'
            $set[0] | Should -Contain 'func-soar-contoso'
            $result.Changed | Should -Be @('Soar__mode')
        }

        It 'uses the existing setting name when its casing differs' {
            $global:SoarTestSettingNames = @('Soar__Mode')
            $null = & $script:Script @script:Fn -Mode Off
            (Get-AzWrite)[0] | Should -Contain 'Soar__Mode=Off'
        }

        It 'creates the setting with the config casing when it is missing' {
            $global:SoarTestSettingNames = @()
            $null = & $script:Script @script:Fn -Action DisableUser -Enabled $false
            (Get-AzWrite)[0] | Should -Contain 'Soar__actions__DisableUser__enabled=false'
        }

        It 'refuses when two settings differ only by case' {
            $global:SoarTestSettingNames = @('Soar__mode', 'Soar__Mode')
            { & $script:Script @script:Fn -Mode Off } | Should -Throw '*several settings*'
            (Get-AzWrite).Count | Should -Be 0
        }

        It 'sets a per-action switch' {
            $null = & $script:Script @script:Fn -Action IsolateDevice -Enabled $false
            (Get-AzWrite)[0] | Should -Contain 'Soar__actions__IsolateDevice__enabled=false'
        }

        It 'does nothing when the value is already set' {
            $global:SoarTestCurrentSetting = 'Off'
            $global:SoarTestSettingNames += 'SOAR_KILL_SWITCH'
            $result = & $script:Script @script:Fn -Mode Off
            (Get-AzWrite).Count | Should -Be 0
            $result.Unchanged | Should -Be @('Soar__mode')
        }

        It 'adds the marker when the app is already off without one' {
            $global:SoarTestCurrentSetting = 'Off'
            $null = & $script:Script @script:Fn -Mode Off
            (Get-AzWrite)[0] -like 'SOAR_KILL_SWITCH=*' | Should -Not -BeNullOrEmpty
        }

        It 'sets it again when a deployment that was already running replaces the settings' {
            $global:SoarTestDeployments.Enqueue('soar-contoso-prod-1.0.0-1')
            $global:SoarTestDeployments.Enqueue({ $global:SoarTestLive = @{ Soar__mode = 'Enforce' } })
            $null = & $script:Script @script:Fn -Mode Off
            (Get-AzWrite).Count | Should -Be 2
            $global:SoarTestLive['Soar__mode'] | Should -Be 'Off'
            $global:SoarTestLive['SOAR_KILL_SWITCH'] | Should -BeLike 'Soar__mode set to Off at *'
        }

        It 'keeps the switch on when it is pressed again during a deployment (<Mode>)' -ForEach @(
            @{ Mode = 'Off'; Refusal = '' }
            # Refused, because Off is stricter. Off still has to survive the deployment.
            @{ Mode = 'DryRun'; Refusal = '*already stricter*' }
        ) {
            $global:SoarTestCurrentSetting = 'Off'
            $global:SoarTestSettingNames += 'SOAR_KILL_SWITCH'
            $global:SoarTestDeployments.Enqueue('soar-contoso-prod-1.0.0-1')
            $global:SoarTestDeployments.Enqueue({ $global:SoarTestLive = @{ Soar__mode = 'Enforce' } })
            $press = { $null = & $script:Script @script:Fn -Mode $Mode -OnlyStricter }
            if ($Refusal) { $press | Should -Throw $Refusal } else { & $press }
            $global:SoarTestLive['Soar__mode'] | Should -Be 'Off'
            $global:SoarTestLive.ContainsKey('SOAR_KILL_SWITCH') | Should -BeTrue
        }

        It 'does not wait for a deployment when things are put back' {
            $global:SoarTestDeployments.Enqueue('soar-contoso-prod-1.0.0-1')
            $null = & $script:Script @script:Fn -Mode Enforce -WarningAction SilentlyContinue
            @($global:SoarTestAzCalls | Where-Object { $_[0] -eq 'deployment' }).Count | Should -Be 0
        }

        It 'still reports the switch as on when deployments can''t be listed' {
            $global:SoarTestDeployments.Enqueue({ throw 'forbidden' })
            $result = & $script:Script @script:Fn -Mode Off -WarningVariable warnings -WarningAction SilentlyContinue
            $result.Changed | Should -Be @('Soar__mode')
            "$warnings" | Should -BeLike "*couldn't be checked*forbidden*"
        }

        It 'gives up after -HoldMinutes, and says so' {
            1..3 | ForEach-Object { $global:SoarTestDeployments.Enqueue('soar-contoso-prod-1.0.0-1') }
            $null = & $script:Script @script:Fn -Mode Off -HoldMinutes 0 -WarningVariable warnings -WarningAction SilentlyContinue
            "$warnings" | Should -BeLike '*cancel the deployment (soar-contoso-prod-1.0.0-1)*'
        }

        It 'marks the app so an automatic deployment can''t switch it back on' {
            $null = & $script:Script @script:Fn -Mode Off
            (Get-AzWrite)[0] | Where-Object { $_ -like 'SOAR_KILL_SWITCH=*' } | Should -BeLike 'SOAR_KILL_SWITCH=Soar__mode set to Off at * UTC'
            $global:SoarTestAzCalls.Clear()
            $null = & $script:Script @script:Fn -Action IsolateDevice -Enabled $false
            (Get-AzWrite)[0] -like 'SOAR_KILL_SWITCH=*' | Should -Not -BeNullOrEmpty
        }

        It 'clears the marker when things are put back (<Name>)' -ForEach @(
            @{ Name = 'mode'; Change = @{ Mode = 'Enforce' }; Current = 'Off' }
            @{ Name = 'mode already right'; Change = @{ Mode = 'Enforce' }; Current = 'Enforce' }
            @{ Name = 'action'; Change = @{ Action = 'IsolateDevice'; Enabled = $true }; Current = 'false' }
        ) {
            $global:SoarTestCurrentSetting = $Current
            $global:SoarTestSettingNames += 'SOAR_KILL_SWITCH'
            $null = & $script:Script @script:Fn @Change
            @($global:SoarTestAzCalls | Where-Object { $_ -contains 'delete' -and $_ -contains 'SOAR_KILL_SWITCH' }).Count | Should -Be 1
            @(Get-AzWrite | ForEach-Object { $_ } | Where-Object { $_ -like 'SOAR_KILL_SWITCH=*' }).Count | Should -Be 0
        }

        It 'with -OnlyStricter goes from <From> to <To>: <Allowed>' -ForEach @(
            @{ From = 'Enforce'; To = 'Off'; Allowed = $true }
            @{ From = 'enforce'; To = 'Off'; Allowed = $true }
            @{ From = 'UnknownMode'; To = 'Off'; Allowed = $true }
            @{ From = 'Enforce'; To = 'ApprovalOnly'; Allowed = $true }
            @{ From = 'Off'; To = 'DryRun'; Allowed = $false }
            @{ From = 'off'; To = 'DryRun'; Allowed = $false }
            @{ From = 'DryRun'; To = 'ApprovalOnly'; Allowed = $false }
        ) {
            $global:SoarTestCurrentSetting = $From
            if ($Allowed) { $null = & $script:Script @script:Fn -Mode $To -OnlyStricter }
            else { { & $script:Script @script:Fn -Mode $To -OnlyStricter } | Should -Throw '*already stricter*' }
            (Get-AzWrite).Count | Should -Be ($Allowed ? 1 : 0)
        }

        It 'with -WhatIf reads but writes nothing' {
            $null = & $script:Script -Client contoso -ResourceGroup rg-soar-prod -FunctionAppName func-soar-contoso -Mode Off -WhatIf
            (Get-AzWrite).Count | Should -Be 0
            @($global:SoarTestAzCalls | Where-Object { $_ -contains 'list' }).Count | Should -Be 2
        }

        It 'reads setting names and only the one value it changes, never all values' {
            $null = & $script:Script @script:Fn -Mode DryRun
            $queries = @($global:SoarTestAzCalls | Where-Object { $_[0] -eq 'functionapp' -and $_ -contains 'list' } | ForEach-Object { $_[([array]::IndexOf($_, '--query') + 1)] })
            $queries[0..1] | Should -Be @('[].name', "[?name=='Soar__mode'].value | [0]")
            # Then the two it wrote, to check no deployment replaced them.
            $queries.Count | Should -Be 3
            $queries[2] | Should -BeLike "[[]?*name=='Soar__mode'*].{name:name, value:value}"
            $queries[2] | Should -BeLike "*name=='SOAR_KILL_SWITCH'*"
        }

        It 'passes -Subscription through to az' {
            $null = & $script:Script @script:Fn -Mode Off -Subscription $global:SoarTestSub
            foreach ($call in $global:SoarTestAzCalls) { $call | Should -Contain $global:SoarTestSub }
        }

        It 'accepts a subscription name as Azure allows it (<Name>)' -ForEach @(
            @{ Name = 'Contoso (Prod), AU' }
            @{ Name = 'Pay-As-You-Go' }
            @{ Name = "Soci$([char]0xE9)t$([char]0xE9) d'essai" }
        ) {
            $null = & $script:Script @script:Fn -Mode Off -Subscription $Name
            foreach ($call in $global:SoarTestAzCalls) { $call | Should -Contain $Name }
        }

        It 'refuses a subscription az or a shell would misread (<Name>)' -ForEach @(
            @{ Name = '--debug' }
            @{ Name = '@file' }
            @{ Name = 'a & b' }
            @{ Name = "a`n" }
        ) {
            { & $script:Script @script:Fn -Mode Off -Subscription $Name } | Should -Throw '*Use the subscription ID*'
        }

        It 'requires -FunctionAppName' {
            { & $script:Script -Client contoso -ResourceGroup rg-soar-prod -Mode Off -Confirm:$false } | Should -Throw '*-FunctionAppName*'
        }

        It 'rejects an action key that is not a simple name' {
            { & $script:Script @script:Fn -Action 'Isolate=true;x' -Enabled $false } | Should -Throw
        }

        It 'rejects malformed resource names' {
            { & $script:Script -Client contoso -ResourceGroup rg-soar-prod -FunctionAppName '../bad' -Mode Off -Confirm:$false } | Should -Throw
            { & $script:Script -Client contoso -ResourceGroup rg-soar-prod -FunctionAppName func-soar-contoso -Subscription 'bad/sub' -Mode Off -Confirm:$false } | Should -Throw
        }
    }

    Context 'AutomationRules level' {
        BeforeEach {
            $script:RuleParams = @{ Client = 'contoso'; ResourceGroup = 'rg-soar-prod'; Level = 'AutomationRules'; LogicAppName = 'la-soar-contoso'
                WorkspaceResourceGroup = 'rg-sentinel'; WorkspaceName = 'law-sentinel'; Confirm = $false }
        }

        It 'disables only enabled rules that run this client''s SOAR playbooks' {
            $global:SoarTestRules += @{ name = 'r4'; etag = '"e4"'; properties = @{ displayName = 'Sibling pilot rule'; order = 4
                    triggeringLogic = @{ isEnabled = $true; triggersOn = 'Incidents'; triggersWhen = 'Created' }
                    actions = @(@{ order = 1; actionType = 'RunPlaybook'; actionConfiguration = @{ tenantId = $script:TenantId
                                logicAppResourceId = "/subscriptions/$global:SoarTestSub/resourceGroups/rg-soar-prod/providers/Microsoft.Web/sites/la-soar-contoso-pilot/workflows/respond-user" } }) } }
            $result = & $script:Script @script:RuleParams -Mode Off
            $puts = Get-AzWrite
            $puts.Count | Should -Be 1
            ($puts[0] | Where-Object { $_ -like 'https://*' }) | Should -Match '/automationRules/r1\?api-version='
            $result.Changed | Should -Be @('SOAR respond-user')
            $result.Unchanged | Should -Be @('SOAR notify (already off)')

            $bodyArg = $puts[0][([array]::IndexOf($puts[0], '--body') + 1)]
            $bodyArg | Should -BeLike '@*'
        }

        It 'sends the rule back with isEnabled false and its etag' {
            Mock Set-Content { $global:SoarTestBody = $Value }
            $null = & $script:Script @script:RuleParams -Mode Off
            $body = $global:SoarTestBody | ConvertFrom-Json -AsHashtable
            $body.properties.triggeringLogic.isEnabled | Should -BeFalse
            $body.etag | Should -Be '"e1"'
            $body.properties.actions[0].actionType | Should -Be 'RunPlaybook'
        }

        It 'enables the disabled SOAR rule for any mode other than Off' {
            $result = & $script:Script @script:RuleParams -Mode DryRun
            $result.Changed | Should -Be @('SOAR notify (already off)')
        }

        It 'with -WhatIf writes nothing' {
            $p = $script:RuleParams.Clone(); $p.Remove('Confirm')
            $null = & $script:Script @p -Mode Off -WhatIf
            (Get-AzWrite).Count | Should -Be 0
        }

        It 'refuses -Action at this level' {
            { & $script:Script @script:RuleParams -Action IsolateDevice -Enabled $false } | Should -Throw '*AppSetting level only*'
        }

        It 'refuses unsafe automation rules nextLink (<Uri>)' -ForEach @(
            @{ Uri = 'https://evil.example/automationRules?skip=1' }
            @{ Uri = 'https://user@management.azure.com/subscriptions/x/automationRules?skip=1' }
            @{ Uri = 'https://management.azure.com:8443/subscriptions/x/automationRules?skip=1' }
            @{ Uri = 'http://management.azure.com/subscriptions/x/automationRules?skip=1' }
        ) {
            Mock Invoke-SoarAzCli {
                if ($Arguments[0] -eq 'account') { return $global:SoarTestSub }
                if ($Arguments[0] -eq 'rest' -and $Arguments -contains 'get') { return @{ value = @(); nextLink = $Uri } }
                return $null
            }
            { & $script:Script @script:RuleParams -Mode Off } | Should -Throw '*outside management.azure.com*'
        }

        It 'refuses repeated automation rules nextLink cycles' {
            Mock Invoke-SoarAzCli {
                if ($Arguments[0] -eq 'account') { return $global:SoarTestSub }
                if ($Arguments[0] -eq 'rest' -and $Arguments -contains 'get') {
                    return @{ value = @(); nextLink = 'https://management.azure.com/subscriptions/x/automationRules?skiptoken=loop' }
                }
                return $null
            }
            { & $script:Script @script:RuleParams -Mode Off } | Should -Throw '*repeated automation rules nextLink*'
        }

        It 'still disables the other rules when one fails, then says which is left' {
            $second = @{ name = 'r5'; etag = '"e5"'; properties = @{ displayName = 'SOAR respond-device'; order = 5
                    triggeringLogic = @{ isEnabled = $true; triggersOn = 'Incidents'; triggersWhen = 'Created' }
                    actions = $global:SoarTestRules[0]['properties']['actions'] } }
            $global:SoarTestRules += $second
            $global:SoarTestPuts = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-SoarAzCli {
                if ($Arguments[0] -eq 'account') { return $global:SoarTestSub }
                if ($Arguments -contains 'get') { return @{ value = $global:SoarTestRules } }
                $url = $Arguments | Where-Object { $_ -like 'https://*' }
                if ($url -like '*/r1?*') { throw 'az rest failed (1): Conflict' }
                $global:SoarTestPuts.Add($url)
            }
            { & $script:Script @script:RuleParams -Mode Off } | Should -Throw '1 automation rule(s) are still enabled*LogicApps*SOAR respond-user: *Conflict*'
            $global:SoarTestPuts.Count | Should -Be 1
            $global:SoarTestPuts[0] | Should -BeLike '*/r5?*'
        }

        It 'fails when the list of rules cannot be read, rather than say there are none (<Name>)' -ForEach @(
            @{ Name = 'empty'; Page = $null }
            @{ Name = 'no value'; Page = @{ error = 'x' } }
        ) {
            $global:SoarTestPage = $Page
            Mock Invoke-SoarAzCli { if ($Arguments[0] -eq 'account') { return $global:SoarTestSub }; return $global:SoarTestPage }
            { & $script:Script @script:RuleParams -Mode Off } | Should -Throw "*couldn't be read*"
        }

        It 'refuses unexpected automation rule names containing path characters' {
            $global:SoarTestRules[0]['name'] = '../other-rule'
            { & $script:Script @script:RuleParams -Mode Off } | Should -Throw '*Unexpected automation rule name*'
            (Get-AzWrite).Count | Should -Be 0
        }
    }

    Context 'LogicApps level' {
        BeforeEach {
            $script:La = @{ Client = 'contoso'; ResourceGroup = 'rg-soar-prod'; Level = 'LogicApps'; LogicAppName = 'la-soar-contoso'; Confirm = $false }
        }

        It 'stops a running Logic App for -Mode Off' {
            $null = & $script:Script @script:La -Mode Off
            (Get-AzWrite)[0][0..1] | Should -Be @('logicapp', 'stop')
        }

        It 'starts a stopped Logic App for other modes' {
            $global:SoarTestLogicAppState = 'Stopped'
            $null = & $script:Script @script:La -Mode ApprovalOnly
            (Get-AzWrite)[0][0..1] | Should -Be @('logicapp', 'start')
        }

        It 'does nothing when already in the requested state' {
            $global:SoarTestLogicAppState = 'Stopped'
            $null = & $script:Script @script:La -Mode Off
            (Get-AzWrite).Count | Should -Be 0
        }

        It 'with -WhatIf writes nothing' {
            $p = $script:La.Clone(); $p.Remove('Confirm')
            $null = & $script:Script @p -Mode Off -WhatIf
            (Get-AzWrite).Count | Should -Be 0
        }
    }
}

Describe 'Invoke-SoarAzCli' {
    It 'throws with the az error when az exits non-zero' {
        # Native az stderr arrives under 2>&1 as ErrorRecord objects, not through Write-Error.
        function az { [System.Management.Automation.ErrorRecord]::new([Exception]::new('ERROR: boom'), 'az', 'NotSpecified', $null); $global:LASTEXITCODE = 3 }
        { Invoke-SoarAzCli -Arguments @('group', 'show', '-n', 'x') } | Should -Throw '*failed (3)*boom*'
    }

    It 'parses JSON output' {
        function az { '{"a":1}'; $global:LASTEXITCODE = 0 }
        (Invoke-SoarAzCli -Arguments @('x'))['a'] | Should -Be 1
    }
}

AfterAll { Remove-SoarTestGlobal }
