#Requires -Version 7.4
<#
.SYNOPSIS
    Operates the SOAR kill switch at one of the three levels in DESIGN.md 9.3.
.DESCRIPTION
    Levels, fastest first:

      AppSetting       Sets Soar__Mode (Off | DryRun | ApprovalOnly | Enforce) on the responder Function app, or a
                       per-action switch Soar__Actions__<Key>__Enabled. The app restarts within seconds.
      AutomationRules  Enables or disables the Sentinel automation rules whose playbook actions point at the
                       client's SOAR Logic App (-Mode Off disables, any other mode enables).
      LogicApps        Stops (-Mode Off) or starts the Logic App Standard site, so no playbook runs.

    Shows the current state and the change, then asks for confirmation (ConfirmImpact High); -WhatIf shows the
    change and makes none; -Confirm:$false skips the prompt for automation.

    The AppSetting level also leaves a marker, SOAR_KILL_SWITCH, on the Function app. deploy-client.yml refuses to
    deploy while it's there, because a deployment re-applies soar.config.json and would switch everything back on
    (an automatic update could do that in the middle of an incident). The marker goes when you set the mode back to
    the one in soar.config.json, switch the action back on, or deploy with "clear_kill_switch".

    A deployment that's already running replaces every app setting, which would undo the switch without a word. So
    after setting it, this waits for any running deployment of this client and sets it again if it was replaced. The
    switch is on the whole time apart from a few seconds: don't interrupt it. deploy-client.yml sees the marker before
    its next step and stops.

    Automation rule and Logic App state have no marker: a deployment turns them back on.

    Uses the Azure CLI (az login as the operator, through PIM). Needs Website Contributor on the Function app and
    Logic App and Microsoft Sentinel Contributor on the workspace for the automation-rules level.
.PARAMETER Client
    Client short name, for the record and the default resource names.
.PARAMETER ResourceGroup
    SOAR resource group (rg-soar-prod).
.PARAMETER Subscription
    Optional subscription ID or name.
.PARAMETER Level
    AppSetting (default), AutomationRules or LogicApps.
.PARAMETER Mode
    Off, DryRun, ApprovalOnly or Enforce.
.PARAMETER OnlyStricter
    Refuse a mode that's looser than the current one. The Kill switch workflow uses this, so the button can stop
    things but never start them.
.PARAMETER Action
    Per-action switch key, for example IsolateDevice. Use with -Enabled. AppSetting level only.
.PARAMETER Enabled
    With -Action: $true or $false.
.PARAMETER FunctionAppName
    Responder Function app. Needed for -Level AppSetting.
.PARAMETER LogicAppName
    Logic App Standard site. Needed for -Level LogicApps and AutomationRules.
.PARAMETER HoldMinutes
    How long to keep checking while a deployment runs. The default is longer than a deployment job may take.
.PARAMETER WorkspaceResourceGroup
    Resource group of the Sentinel workspace. Needed for -Level AutomationRules.
.PARAMETER WorkspaceName
    Sentinel workspace name. Needed for -Level AutomationRules.
.EXAMPLE
    ./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -FunctionAppName func-soar-<client> -Mode Off
.EXAMPLE
    ./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -FunctionAppName func-soar-<client> -Action IsolateDevice -Enabled $false -WhatIf
.EXAMPLE
    ./scripts/Set-KillSwitch.ps1 -Client <client> -ResourceGroup rg-soar-prod -Level AutomationRules -Mode Off `
        -LogicAppName la-soar-<client> -WorkspaceResourceGroup rg-sentinel -WorkspaceName law-sentinel
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Mode')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidatePattern('^[-\w\._\(\)]{1,90}$')]
    [string] $ResourceGroup,

    # Names can hold brackets, commas and accents, as in "Contoso (Prod)". Only what a shell or az would misread is refused.
    [ValidatePattern('^[^\s@/\\"%&|<>^;-][^/\\"%&|<>^;\r\n]{0,127}\z', ErrorMessage = 'That subscription name has a character this script refuses. Use the subscription ID.')]
    [string] $Subscription,

    [ValidateSet('AppSetting', 'AutomationRules', 'LogicApps')]
    [string] $Level = 'AppSetting',

    [Parameter(Mandatory, ParameterSetName = 'Mode')]
    [ValidateSet('Off', 'DryRun', 'ApprovalOnly', 'Enforce')]
    [string] $Mode,

    [Parameter(ParameterSetName = 'Mode')]
    [switch] $OnlyStricter,

    [Parameter(Mandatory, ParameterSetName = 'Action')]
    [ValidatePattern('^[A-Za-z][A-Za-z0-9]{1,63}$')]
    [string] $Action,

    [Parameter(Mandatory, ParameterSetName = 'Action')]
    [bool] $Enabled,

    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{1,59}$')]
    [string] $FunctionAppName,

    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{1,59}$')]
    [string] $LogicAppName,

    [ValidatePattern('^[-\w\._\(\)]{1,90}$')]
    [string] $WorkspaceResourceGroup,

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{2,62}$')]
    [string] $WorkspaceName,

    [ValidateRange(0, 240)]
    [int] $HoldMinutes = 65
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$sentinelApi = '2025-09-01'
$common = @()
if ($Subscription) { $common = @('--subscription', $Subscription) }

function Get-SubscriptionId {
    $id = Invoke-SoarAzCli -Arguments (@('account', 'show', '--query', 'id', '-o', 'tsv') + $common) -Raw
    return $id.Trim()
}

function Set-AppSetting {
    # Plain "NAME=value" pairs, never secrets.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller asks.')]
    param([string[]] $Pairs)
    $null = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'set', '-g', $ResourceGroup, '-n', $FunctionAppName,
            '--settings') + $Pairs + @('-o', 'none') + $common)
}

function Wait-RunningDeployment {
    # Keeps $Pairs set until no deployment of this client is running. Looks for deployments first and reads the settings
    # second, so when it finds none, nothing is left that could replace what it then reads.
    # -Resume: the settings were read just now and are right, so there's only something to do if a deployment is running.
    param([string[]] $Pairs, [int] $Minutes, [switch] $Resume)

    $expected = @{}
    foreach ($pair in $Pairs) { $key, $val = $pair -split '=', 2; $expected[$key] = $val }
    $filter = @($expected.Keys | ForEach-Object { "name=='$_'" }) -join ' || '
    $deadline = (Get-Date).AddMinutes($Minutes)
    $said = $false
    while ($true) {
        $running = @(Invoke-SoarAzCli -Arguments (@('deployment', 'group', 'list', '-g', $ResourceGroup, '--query',
                    "[?starts_with(name, 'soar-$Client-') && (properties.provisioningState=='Running' || properties.provisioningState=='Accepted')].name", '-o', 'json') + $common) | Where-Object { $_ })
        if ($Resume -and $running.Count -eq 0) { return }
        $Resume = $false
        $now = @{}
        foreach ($setting in @(Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $FunctionAppName,
                        '--query', "[?$filter].{name:name, value:value}", '-o', 'json') + $common) | Where-Object { $_ })) { $now[$setting.name] = $setting.value }

        $lost = @($expected.Keys | Where-Object { $now[$_] -cne $expected[$_] })
        if ($lost.Count -gt 0) {
            Write-Host 'A deployment replaced the setting. Setting it again.'
            Set-AppSetting -Pairs $Pairs
        }
        elseif ($running.Count -eq 0) { return }

        if ((Get-Date) -ge $deadline) {
            Write-Warning "Still not settled after $Minutes minutes. Check $FunctionAppName by hand, and cancel the deployment ($($running -join ', '))."
            return
        }
        if ($running.Count -gt 0 -and -not $said) {
            Write-Host "The switch is on. A deployment is running ($($running -join ', ')), so this keeps it on until that ends. Don't interrupt it."
            $said = $true
        }
        Start-Sleep -Seconds 10
    }
}

function Resume-Hold {
    # The switch is on already, and this press may have ended the run that was keeping it on (kill-switch.yml cancels the
    # one before). So this one takes over.
    param([string] $Name, [string] $Value, [string] $Marker)

    if ($WhatIfPreference) { return }
    try {
        $text = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $FunctionAppName,
                '--query', "[?name=='$Marker'].value | [0]", '-o', 'tsv') + $common) -Raw
        Wait-RunningDeployment -Pairs @("$Name=$Value", "$Marker=$("$text".Trim())") -Minutes $HoldMinutes -Resume
    }
    catch {
        Write-Warning "The switch is on, but it couldn't be checked for a running deployment, which could replace it: $($_.Exception.Message) Run this again in a few minutes."
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Action' -and $Level -ne 'AppSetting') {
    throw '-Action works at the AppSetting level only. Automation rules and Logic Apps are switched as a whole.'
}

$result = [ordered]@{ Client = $Client; Level = $Level; Changed = @(); Unchanged = @() }

switch ($Level) {
    'AppSetting' {
        if (-not $FunctionAppName) { throw '-FunctionAppName is required for -Level AppSetting.' }
        # Default names use the casing ConvertTo-AppSettings writes from soar.config.json, so a deploy and the
        # kill switch touch the same setting. On Linux plans app settings are environment variables, whose names
        # are case-sensitive; two settings differing only in case would leave .NET to pick one.
        if ($PSCmdlet.ParameterSetName -eq 'Mode') {
            $name = 'Soar__mode'
            $value = $Mode
        }
        else {
            $name = "Soar__actions__${Action}__enabled"
            $value = $Enabled ? 'true' : 'false'
        }

        # Names only (they aren't sensitive); then the one value we change. Other values are never read or echoed.
        $names = @(Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $FunctionAppName,
                    '--query', '[].name', '-o', 'json') + $common))
        $existing = @($names | Where-Object { $_ -ieq $name })
        if ($existing.Count -gt 1) {
            throw "$FunctionAppName has several settings named like $name ($($existing -join ', ')). Remove the duplicates first."
        }
        if ($existing.Count -eq 1) { $name = $existing[0] }

        $current = ''
        if ($existing.Count -eq 1) {
            $current = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $FunctionAppName,
                    '--query', "[?name=='$name'].value | [0]", '-o', 'tsv') + $common) -Raw
            $current = "$current".Trim()
        }
        $shown = $current ? $current : '(unset)'
        $marker = 'SOAR_KILL_SWITCH'
        $hasMarker = $names -contains $marker
        if ($PSCmdlet.ParameterSetName -eq 'Mode') {
            $modes = 'Off', 'DryRun', 'ApprovalOnly', 'Enforce'
            # The app's default is DryRun when the setting is missing (SoarOptions.Mode). Match case-insensitively and
            # treat an unrecognised current value as permissive so a corrupted setting never blocks engaging the switch.
            $currentMode = $current ? $current : 'DryRun'
            $currentRank = [array]::FindIndex($modes, [Predicate[string]] { param($m) $m -ieq $currentMode })
            $targetRank = [array]::FindIndex($modes, [Predicate[string]] { param($m) $m -ieq $Mode })
            if ($OnlyStricter -and $currentRank -ge 0 -and $targetRank -gt $currentRank) {
                if ($hasMarker) { Resume-Hold -Name $name -Value $current -Marker $marker }
                throw "$FunctionAppName is in $shown, which is already stricter than $Mode. This only makes things stricter."
            }
        }

        # Is this switching something off, or putting things back the way Git has them?
        if ($PSCmdlet.ParameterSetName -eq 'Mode') {
            $configPath = Join-Path $PSScriptRoot "../clients/$Client/soar.config.json"
            $normal = (Test-Path -LiteralPath $configPath) ? (Read-SoarJson -Path $configPath)['mode'] : 'Enforce'
            $restoring = $Mode -eq $normal
        }
        else { $restoring = $Enabled }

        # Already right, and nothing to add: when switching off, that includes the marker, or the next deployment would
        # switch it back on.
        if ($current -ceq $value -and ($restoring -or $hasMarker)) {
            Write-Host "$FunctionAppName $name is already $value."
            $result.Unchanged += $name
            if (-not $restoring) { Resume-Hold -Name $name -Value $value -Marker $marker }
            if ($restoring -and $hasMarker -and $PSCmdlet.ShouldProcess("$FunctionAppName ($Client)", 'Remove the kill switch marker, so deployments work again.')) {
                $null = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'delete', '-g', $ResourceGroup, '-n', $FunctionAppName,
                        '--setting-names', $marker, '-o', 'none') + $common)
            }
            break
        }

        $impact = if ($PSCmdlet.ParameterSetName -eq 'Mode') {
            switch ($Mode) {
                'Off' { 'The responder stops all actions, cards and write-back.' }
                'DryRun' { 'The responder enriches and writes back but calls no response API.' }
                'ApprovalOnly' { 'Every action waits for a Teams approval.' }
                'Enforce' { 'Auto actions run without approval. Make sure DryRun and pilot have been signed off (DESIGN.md 13.1).' }
            }
        }
        else { "Action $Action is $($Enabled ? 'allowed' : 'blocked') for client $Client." }

        if ($PSCmdlet.ShouldProcess("$FunctionAppName ($Client)", "Set $name from $shown to $value. $impact The app restarts.")) {
            $pairs = @("$name=$value")
            if (-not $restoring) { $pairs += "$marker=$name set to $value at $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC" }
            Set-AppSetting -Pairs $pairs
            if ($restoring -and $hasMarker) {
                $null = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'delete', '-g', $ResourceGroup, '-n', $FunctionAppName,
                        '--setting-names', $marker, '-o', 'none') + $common)
            }
            Write-Host ("$FunctionAppName $name set to $value. " + ($restoring ? 'Deployments work as normal.'
                    : "Deployments to this environment are blocked until it's put back. To keep it this way, also change clients/$Client/soar.config.json."))
            $result.Changed += $name

            if (-not $restoring) {
                try { Wait-RunningDeployment -Pairs $pairs -Minutes $HoldMinutes }
                catch {
                    # The switch itself worked. Say what wasn't checked rather than report the whole thing as failed.
                    Write-Warning "The switch is on, but it couldn't be checked for a running deployment, which could replace it: $($_.Exception.Message) Run this again in a few minutes."
                }
            }
        }
    }

    'AutomationRules' {
        if (-not ($LogicAppName -and $WorkspaceResourceGroup -and $WorkspaceName)) {
            throw '-Level AutomationRules needs -LogicAppName, -WorkspaceResourceGroup and -WorkspaceName.'
        }
        if ($PSCmdlet.ParameterSetName -ne 'Mode') { throw '-Level AutomationRules needs -Mode.' }
        $enable = $Mode -ne 'Off'
        $subscriptionId = Get-SubscriptionId
        $base = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$WorkspaceResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights/automationRules"
        $logicAppId = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Web/sites/$LogicAppName"
        $logicAppWorkflowPrefix = "$logicAppId/workflows/"

        $rules = [System.Collections.Generic.List[object]]::new()
        $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $pages = 0
        $maxPages = 200
        $page = Invoke-SoarAzCli -Arguments (@('rest', '--method', 'get', '--url', "$base`?api-version=$sentinelApi") + $common)
        while ($true) {
            if ($page -isnot [System.Collections.IDictionary] -or -not $page.ContainsKey('value')) {
                throw "The list of automation rules on $WorkspaceName couldn't be read, so nothing was changed. To stop everything now, use -Level LogicApps."
            }
            $pages++
            if ($pages -gt $maxPages) {
                throw "Automation rules paging exceeded $maxPages pages."
            }
            foreach ($rule in @($page['value'])) { $rules.Add($rule) }
            $nextLink = $page['nextLink']
            if ($nextLink) {
                $nextText = [string]$nextLink
                [uri]$parsed = $null
                if (-not [uri]::TryCreate($nextText, [System.UriKind]::Absolute, [ref]$parsed) -or
                    $parsed.Scheme -ne 'https' -or -not $parsed.IsDefaultPort -or $parsed.UserInfo -or $parsed.Host -ne 'management.azure.com') {
                    throw 'Refusing automation rules nextLink outside management.azure.com.'
                }
                if (-not $visited.Add($nextText)) {
                    throw 'Refusing repeated automation rules nextLink.'
                }
                $page = Invoke-SoarAzCli -Arguments (@('rest', '--method', 'get', '--url', $nextText) + $common)
            }
            else { break }
        }

        # Only rules that run one of this client's SOAR playbooks. Logic App Standard workflows are addressed as
        # <site>/workflows/<name>, so require the /workflows/ boundary to avoid matching sibling sites (e.g. -pilot).
        $ours = @($rules | Where-Object {
                @($_['properties']['actions'] | Where-Object {
                        $target = "$($_['actionConfiguration']['logicAppResourceId'])"
                        $_['actionType'] -eq 'RunPlaybook' -and (
                            $target.StartsWith($logicAppWorkflowPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
                            $target.Equals($logicAppId, [System.StringComparison]::OrdinalIgnoreCase)
                        )
                    }).Count -gt 0
            })
        if ($ours.Count -eq 0) {
            Write-Warning "No automation rules in $WorkspaceName run playbooks on $LogicAppName."
            break
        }

        # One rule that won't change mustn't leave the rest running, so try them all and then fail.
        $failed = [System.Collections.Generic.List[string]]::new()
        foreach ($rule in $ours) {
            $display = $rule['properties']['displayName']
            $isEnabled = [bool]$rule['properties']['triggeringLogic']['isEnabled']
            if ($isEnabled -eq $enable) {
                $result.Unchanged += $display
                continue
            }
            if ($PSCmdlet.ShouldProcess("automation rule '$display'", ($enable ? 'Enable' : 'Disable') + " (client $Client)")) {
                try {
                    $ruleName = "$($rule['name'])"
                    if ($ruleName -notmatch '^[A-Za-z0-9_-]{1,128}$') {
                        throw "Unexpected automation rule name '$ruleName'."
                    }
                    $rule['properties']['triggeringLogic']['isEnabled'] = $enable
                    $body = @{ etag = $rule['etag']; properties = @{
                            displayName     = $rule['properties']['displayName']
                            order           = $rule['properties']['order']
                            triggeringLogic = $rule['properties']['triggeringLogic']
                            actions         = $rule['properties']['actions']
                        }
                    } | ConvertTo-Json -Depth 30 -Compress
                    $bodyFile = New-TemporaryFile
                    try {
                        Set-Content -LiteralPath $bodyFile -Value $body -NoNewline
                        $null = Invoke-SoarAzCli -Arguments (@('rest', '--method', 'put', '--url', "$base/$ruleName`?api-version=$sentinelApi",
                                '--body', "@$bodyFile", '-o', 'none') + $common)
                    }
                    finally { Remove-Item -LiteralPath $bodyFile -Force }
                    $result.Changed += $display
                }
                catch { $failed.Add("${display}: $($_.Exception.Message)") }
            }
        }
        Write-Host "Automation rules on ${WorkspaceName}: $($result.Changed.Count) changed, $($result.Unchanged.Count) already $($enable ? 'enabled' : 'disabled')."
        if ($failed.Count -gt 0) {
            throw "$($failed.Count) automation rule(s) are still $($enable ? 'disabled' : 'enabled'). Run this again$($enable ? '' : ', or use -Level LogicApps to stop everything').`n$($failed -join "`n")"
        }
    }

    'LogicApps' {
        if (-not $LogicAppName) { throw '-LogicAppName is required for -Level LogicApps.' }
        if ($PSCmdlet.ParameterSetName -ne 'Mode') { throw '-Level LogicApps needs -Mode.' }
        $start = $Mode -ne 'Off'
        $state = Invoke-SoarAzCli -Arguments (@('logicapp', 'show', '-g', $ResourceGroup, '-n', $LogicAppName, '--query', 'state', '-o', 'tsv') + $common) -Raw
        $state = "$state".Trim()
        $running = $state -eq 'Running'
        if ($running -eq $start) {
            Write-Host "$LogicAppName is already $state."
            $result.Unchanged += $LogicAppName
            break
        }
        $verb = $start ? 'Start' : 'Stop'
        $impact = $start ? 'Playbooks run again.' : 'No playbook runs; incidents still arrive in Sentinel but nothing calls the responder or posts cards.'
        if ($PSCmdlet.ShouldProcess("$LogicAppName ($Client)", "$verb Logic App (now $state). $impact")) {
            $null = Invoke-SoarAzCli -Arguments (@('logicapp', $verb.ToLowerInvariant(), '-g', $ResourceGroup, '-n', $LogicAppName) + $common)
            $result.Changed += $LogicAppName
            Write-Host "$LogicAppName $($start ? 'started' : 'stopped')."
        }
    }
}

return [pscustomobject]$result
