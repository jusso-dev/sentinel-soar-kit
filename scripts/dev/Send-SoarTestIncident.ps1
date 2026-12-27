#Requires -Version 7.4
<#
.SYNOPSIS
    DEV ONLY. Raises a real Sentinel incident for one SOAR playbook, with no Defender licence.
.DESCRIPTION
    Writes one row to SoarTest_CL through the Logs Ingestion API (infra/dev/testIncidents.bicep). Within about
    five minutes the "SOAR-TEST" analytics rule turns it into an incident whose title carries a routing tag, and
    the dev automation rules run the matching playbook. See docs/dev-testing.md.

    Refuses any user that isn't soar-test-*, so a typo can't point the kit at a real account.

    Uses the signed-in Azure CLI session (Monitoring Metrics Publisher on dcr-soar-test-incidents).
.PARAMETER Scenario
    user | device | ioc | email | inbox-rule | oauth-consent | breakglass | privileged-role | notify-high | benign
.EXAMPLE
    ./scripts/dev/Send-SoarTestIncident.ps1 -Scenario user -UserUpn soar-test-victim@contoso.onmicrosoft.com `
        -IngestionEndpoint https://dcr-....ingest.monitor.azure.com -DcrImmutableId dcr-...
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('user', 'device', 'ioc', 'email', 'inbox-rule', 'oauth-consent', 'breakglass', 'privileged-role', 'notify-high', 'benign')]
    [string] $Scenario,

    [Parameter(Mandatory)]
    [ValidatePattern('^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.ingest\.monitor\.azure\.(com|us|cn)/?$')]
    [string] $IngestionEndpoint,

    [Parameter(Mandatory)]
    [ValidatePattern('^dcr-[0-9a-fA-F]{32}$')]
    [string] $DcrImmutableId,

    [string] $UserUpn,
    [string] $UserObjectId,
    [ValidateSet('Informational', 'Low', 'Medium', 'High')] [string] $Severity,
    [string] $HostName = 'soar-test-vm01',
    [string] $IpAddress = '203.0.113.66',
    [string] $Url = 'http://soar-test.example/login',
    [string] $FileHash = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    [string] $AppId,
    [string] $AppName = 'SOAR test app',
    [string] $NetworkMessageId,
    [string] $Recipient
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../SoarCommon.ps1')

$testUpnPattern = '^soar-test-[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
if ($UserUpn -and $UserUpn -notmatch $testUpnPattern) {
    throw "UserUpn must be a valid soar-test-* account (got '$UserUpn'). The dev kit never targets real users."
}
if ($Recipient -and $Recipient -notmatch $testUpnPattern) {
    throw "Recipient must be a valid soar-test-* account (got '$Recipient'). The dev kit never targets real users."
}
if ($UserObjectId -and $UserObjectId -notmatch $script:SoarGuidPattern) {
    throw "UserObjectId must be a GUID (got '$UserObjectId')."
}
if ($AppId -and $AppId -notmatch $script:SoarGuidPattern) {
    throw "AppId must be a GUID (got '$AppId')."
}

$needsUser = $Scenario -in 'user', 'inbox-rule', 'oauth-consent', 'breakglass', 'privileged-role', 'notify-high', 'email'
if ($needsUser -and -not $UserUpn) { throw "-UserUpn is required for scenario '$Scenario'." }

if ($UserUpn -and -not $UserObjectId) {
    $UserObjectId = (Invoke-SoarAzCli -Arguments @('ad', 'user', 'show', '--id', $UserUpn, '--query', 'id', '-o', 'tsv') -Raw).Trim()
    if (-not $UserObjectId -or $UserObjectId -notmatch $script:SoarGuidPattern) { throw "User $UserUpn not found." }
}

$stamp = (Get-Date).ToUniversalTime().ToString('HH:mm:ss')
$spec = switch ($Scenario) {
    'user' { @{ Tag = '[respond-user]'; Title = 'Compromised user'; Severity = 'High' } }
    'device' { @{ Tag = '[respond-device]'; Title = 'Malware on device'; Severity = 'High'; Host = $true; Hash = $true } }
    'ioc' { @{ Tag = '[respond-ioc]'; Title = 'Known-bad indicators'; Severity = 'Medium'; Ip = $true; Url = $true; Hash = $true } }
    'email' { @{ Tag = '[respond-email]'; Title = 'Email reported by user as phishing'; Severity = 'Medium'; Mail = $true } }
    'inbox-rule' { @{ Tag = '[respond-inbox-rule]'; Title = 'Suspicious inbox forwarding rule'; Severity = 'Medium' } }
    'oauth-consent' { @{ Tag = '[respond-oauth-consent]'; Title = 'Risky OAuth consent'; Severity = 'Medium'; App = $true } }
    'breakglass' { @{ Tag = '[breakglass]'; Title = 'Break-glass account sign-in'; Severity = 'High' } }
    'privileged-role' { @{ Tag = '[privileged-role]'; Title = 'Privileged role assigned outside PIM'; Severity = 'High' } }
    'notify-high' { @{ Tag = ''; Title = 'High severity test incident'; Severity = 'High' } }
    'benign' { @{ Tag = ''; Title = 'SOAR TEST benign scanner'; Severity = 'Low' } }
}

if ($spec['App'] -and -not $AppId) { throw "-AppId (the consented app's client ID) is required for oauth-consent." }
if ($spec['Mail'] -and (-not $NetworkMessageId -or -not $Recipient)) { throw '-NetworkMessageId and -Recipient are required for email.' }

$upnParts = if ($UserUpn) { $UserUpn.Split('@', 2) } else { @('', '') }
$row = [ordered]@{
    TimeGenerated    = (Get-Date).ToUniversalTime().ToString('o')
    Title            = ("SOAR TEST $($spec.Tag) $($spec.Title) $stamp").Trim() -replace '\s+', ' '
    Severity         = if ($Severity) { $Severity } else { $spec.Severity }
    UserId           = "$UserObjectId"
    UserName         = $upnParts[0]
    UserUPNSuffix    = $upnParts[1]
    HostName         = if ($spec['Host']) { $HostName } else { '' }
    IpAddress        = if ($spec['Ip']) { $IpAddress } else { '' }
    Url              = if ($spec['Url']) { $Url } else { '' }
    FileHash         = if ($spec['Hash']) { $FileHash } else { '' }
    AppId            = if ($spec['App']) { $AppId } else { '' }
    AppName          = if ($spec['App']) { $AppName } else { '' }
    NetworkMessageId = if ($spec['Mail']) { $NetworkMessageId } else { '' }
    Recipient        = if ($spec['Mail']) { $Recipient } else { '' }
}
if ($Scenario -eq 'benign') { $row.Title = "SOAR TEST benign scanner $stamp" }

$body = ConvertTo-Json @($row) -Depth 3 -AsArray
$uri = "$($IngestionEndpoint.TrimEnd('/'))/dataCollectionRules/$DcrImmutableId/streams/Custom-SoarTest_CL?api-version=2023-01-01"

if ($PSCmdlet.ShouldProcess($row.Title, 'Send SOAR test row')) {
    $token = (Invoke-SoarAzCli -Arguments @('account', 'get-access-token', '--resource', 'https://monitor.azure.com', '--query', 'accessToken', '-o', 'tsv') -Raw).Trim()
    if (-not $token) { throw 'No Azure Monitor token. Run az login.' }
    try {
        $null = Invoke-RestMethod -Method Post -Uri $uri -Body $body -ContentType 'application/json' `
            -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 30 -MaximumRedirection 0
    }
    finally { Remove-Variable -Name token -ErrorAction SilentlyContinue }
    Write-Output "Sent: $($row.Title) ($($row.Severity)). Expect the incident in about 5 minutes."
}
