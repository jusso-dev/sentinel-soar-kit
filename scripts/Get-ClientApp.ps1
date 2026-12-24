#Requires -Version 7.4
<#
.SYNOPSIS
    Finds a client environment's Function app and Logic App by the tags every deployment sets.
.DESCRIPTION
    Read-only. Matches the soar-client and soar-environment tags rather than guessing names, so it can't return another
    environment's app if it's given the wrong resource group.
.OUTPUTS
    An object with FunctionApp and LogicApp names. Throws when either isn't there, or there's more than one.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidateSet('dev', 'pilot', 'prod')]
    [string] $Environment,

    [Parameter(Mandatory)]
    [ValidatePattern('^[-\w\._\(\)]{1,90}$')]
    [string] $ResourceGroup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$sites = @(Invoke-SoarAzCli -Arguments @('resource', 'list', '--resource-group', $ResourceGroup, '--resource-type', 'Microsoft.Web/sites',
        '--query', "[?tags.`"soar-client`" == '$Client' && tags.`"soar-environment`" == '$Environment'].{name:name, kind:kind}", '-o', 'json') | Where-Object { $_ })
$logic = @($sites | Where-Object { $_.kind -match 'workflowapp' })
$function = @($sites | Where-Object { $_.kind -match 'functionapp' -and $_.kind -notmatch 'workflowapp' })
if ($function.Count -ne 1 -or $logic.Count -ne 1) {
    throw "Expected one Function app and one Logic App for $Client $Environment in $ResourceGroup, found $($function.Count) and $($logic.Count). Has it been deployed?"
}
return [pscustomobject]@{ FunctionApp = $function[0].name; LogicApp = $logic[0].name }
