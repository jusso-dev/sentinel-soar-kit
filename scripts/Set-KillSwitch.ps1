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

    Note: a later deployment re-applies app settings from soar.config.json, so after an incident also set "mode"
    in the config (or the deploy reverts the switch). Automation rule and Logic App state may also be reset by a
    Bicep deployment.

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
.PARAMETER Action
    Per-action switch key, for example IsolateDevice. Use with -Enabled. AppSetting level only.
.PARAMETER Enabled
    With -Action: $true or $false.
.PARAMETER FunctionAppName
    Responder Function app. Needed for -Level AppSetting.
.PARAMETER LogicAppName
    Logic App Standard site. Needed for -Level LogicApps and AutomationRules.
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

    [string] $Subscription,

    [ValidateSet('AppSetting', 'AutomationRules', 'LogicApps')]
    [string] $Level = 'AppSetting',

    [Parameter(Mandatory, ParameterSetName = 'Mode')]
    [ValidateSet('Off', 'DryRun', 'ApprovalOnly', 'Enforce')]
    [string] $Mode,

    [Parameter(Mandatory, ParameterSetName = 'Action')]
    [ValidatePattern('^[A-Za-z][A-Za-z0-9]{1,63}$')]
    [string] $Action,

    [Parameter(Mandatory, ParameterSetName = 'Action')]
    [bool] $Enabled,

    [string] $FunctionAppName,

    [string] $LogicAppName,

    [string] $WorkspaceResourceGroup,

    [string] $WorkspaceName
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
        if ($current -ceq $value) {
            Write-Host "$FunctionAppName $name is already $value."
            $result.Unchanged += $name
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
            $null = Invoke-SoarAzCli -Arguments (@('functionapp', 'config', 'appsettings', 'set', '-g', $ResourceGroup, '-n', $FunctionAppName,
                    '--settings', "$name=$value", '-o', 'none') + $common)
            Write-Host "$FunctionAppName $name set to $value. Also set it in clients/$Client/soar.config.json so the next deploy keeps it."
            $result.Changed += $name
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

        $rules = [System.Collections.Generic.List[object]]::new()
        $page = Invoke-SoarAzCli -Arguments (@('rest', '--method', 'get', '--url', "$base`?api-version=$sentinelApi") + $common)
        while ($page) {
            foreach ($rule in @($page['value'])) { $rules.Add($rule) }
            $page = if ($page['nextLink']) { Invoke-SoarAzCli -Arguments (@('rest', '--method', 'get', '--url', $page['nextLink']) + $common) } else { $null }
        }

        # Only rules that run one of this client's SOAR playbooks. Logic App Standard workflows are addressed as
        # <site>/workflows/<name>, so match the site ID as a prefix.
        $ours = @($rules | Where-Object {
                @($_['properties']['actions'] | Where-Object {
                        $_['actionType'] -eq 'RunPlaybook' -and
                        "$($_['actionConfiguration']['logicAppResourceId'])".StartsWith($logicAppId, [System.StringComparison]::OrdinalIgnoreCase)
                    }).Count -gt 0
            })
        if ($ours.Count -eq 0) {
            Write-Warning "No automation rules in $WorkspaceName run playbooks on $LogicAppName."
            break
        }

        foreach ($rule in $ours) {
            $display = $rule['properties']['displayName']
            $isEnabled = [bool]$rule['properties']['triggeringLogic']['isEnabled']
            if ($isEnabled -eq $enable) {
                $result.Unchanged += $display
                continue
            }
            if ($PSCmdlet.ShouldProcess("automation rule '$display'", ($enable ? 'Enable' : 'Disable') + " (client $Client)")) {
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
                    $null = Invoke-SoarAzCli -Arguments (@('rest', '--method', 'put', '--url', "$base/$($rule['name'])?api-version=$sentinelApi",
                            '--body', "@$bodyFile", '-o', 'none') + $common)
                }
                finally { Remove-Item -LiteralPath $bodyFile -Force }
                $result.Changed += $display
            }
        }
        Write-Host "Automation rules on ${WorkspaceName}: $($result.Changed.Count) changed, $($result.Unchanged.Count) already $($enable ? 'enabled' : 'disabled')."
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
