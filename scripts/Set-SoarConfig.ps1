#Requires -Version 7.4
<#
.SYNOPSIS
    Makes one everyday change to a client's soar.config.json, without editing JSON by hand.
.DESCRIPTION
    Only changes the file. Commit it (or let the change-request workflow open a pull request) and GitOps does the rest.
    The result is checked against the schema first, and nothing is written if it wouldn't be valid.

    Changes:
      playbook               Set how a JSON playbook runs:        -Value <playbook id> -Mode Off|DryRun|ApprovalOnly|Enforce
      mode                   Set the client's overall mode:       -Mode Off|DryRun|ApprovalOnly|Enforce
      allow-domain           Never block this domain:             -Value contoso.com
      remove-allow-domain    Stop allowing this domain:           -Value contoso.com
      allow-ip               Never block this IP or range:        -Value 203.0.113.0/24
      remove-allow-ip        Stop allowing this IP or range:      -Value 203.0.113.0/24
      allow-file             Never block this file hash:          -Value <MD5, SHA-1 or SHA-256>
      remove-allow-file      Stop allowing this file hash:        -Value <MD5, SHA-1 or SHA-256>
      protect-user           Never act on users matching this:    -Value svc-*@contoso.com
      remove-protect-user    Stop protecting users matching this: -Value svc-*@contoso.com
      protect-device         Never act on this device:            -Value <name or Defender machine ID>
      remove-protect-device  Stop protecting this device:         -Value <name or Defender machine ID>
      known-benign           Close incidents with this alert:     -Value "Nessus scan from *" -Owner <email> [-ReviewInDays 90]
      renew-known-benign     Extend a known-benign rule's review: -Value "<pattern or rule name>" [-Owner <email>] [-ReviewInDays 90]
      remove-known-benign    Stop closing this known-benign rule: -Value "<pattern or rule name>"

    A known-benign rule starts in its own DryRun period (noiseReduction.defaultDryRunPeriod), so it only comments at first.
.PARAMETER Client
    Client folder name.
.PARAMETER Change
    Which change to make.
.PARAMETER Value
    What to add, set, renew or remove. See the list above.
.PARAMETER Mode
    For playbook and mode.
.PARAMETER Owner
    For known-benign (required) and renew-known-benign (optional): who answers for the rule.
.PARAMETER ReviewInDays
    For known-benign and renew-known-benign: the rule stops closing incidents after this many days unless someone reviews it.
.PARAMETER Root
    Repo root. Defaults to the parent of this script's folder.
.OUTPUTS
    One object: Changed (bool), Summary (one sentence) and Path.
.EXAMPLE
    ./scripts/Set-SoarConfig.ps1 -Client acme -Change playbook -Value ransomware -Mode DryRun
.EXAMPLE
    ./scripts/Set-SoarConfig.ps1 -Client acme -Change allow-domain -Value partner.example
.EXAMPLE
    ./scripts/Set-SoarConfig.ps1 -Client acme -Change remove-allow-domain -Value partner.example
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(Mandatory)]
    [ValidateSet(
        'playbook', 'mode',
        'allow-domain', 'remove-allow-domain',
        'allow-ip', 'remove-allow-ip',
        'allow-file', 'remove-allow-file',
        'protect-user', 'remove-protect-user',
        'protect-device', 'remove-protect-device',
        'known-benign', 'renew-known-benign', 'remove-known-benign'
    )]
    [string] $Change,

    [string] $Value,

    [ValidateSet('Off', 'DryRun', 'ApprovalOnly', 'Enforce')]
    [string] $Mode,

    [string] $Owner,

    [ValidateRange(1, 365)]
    [int] $ReviewInDays = 90,

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$path = Join-Path $Root "clients/$Client/soar.config.json"
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "There's no client called '$Client'." }
$config = Read-SoarJson -Path $path
# Names pasted from Teams or Word often bring along characters nobody sees, and a name with one in it protects nobody.
$Value = ("$Value" -replace '\p{Cf}' -replace '\p{Zs}', ' ').Trim()
$Owner = ("$Owner" -replace '\p{Cf}' -replace '\p{Zs}', ' ').Trim()

if ($Change -ne 'mode' -and -not $Value) { throw "'$Change' needs a value." }
if ($Change -in 'mode', 'playbook' -and -not $Mode) { throw "'$Change' needs a mode: Off, DryRun, ApprovalOnly or Enforce." }

# Anyone can get a name under these, and phishing pages often have one. Allowing one of them switches blocking off for all.
$sharedHosts = @(
    'azurewebsites.net', 'core.windows.net', 'blob.core.windows.net', 'web.core.windows.net', 'windows.net', 'cloudapp.net', 'cloudapp.azure.com',
    'azureedge.net', 'azurefd.net', 'trafficmanager.net', 'azurestaticapps.net', 'sharepoint.com', 'onmicrosoft.com',
    'amazonaws.com', 's3.amazonaws.com', 'cloudfront.net', 'awsapprunner.com', 'amplifyapp.com',
    'web.app', 'firebaseapp.com', 'appspot.com', 'run.app', 'googleusercontent.com', 'blogspot.com',
    'github.io', 'githubusercontent.com', 'gitlab.io', 'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com',
    'netlify.app', 'vercel.app', 'herokuapp.com', 'onrender.com', 'glitch.me', 'repl.co', 'ngrok.io', 'ngrok-free.app',
    'weebly.com', 'wixsite.com', 'wordpress.com', 'webflow.io', 'duckdns.org'
)

function Add-ToList {
    # Adds $Value to a list like allowlist.domains, creating what's missing. Returns $false when it's already there.
    param([string] $Section, [string] $Name, [string] $Item)
    if (-not $config.Contains($Section)) { $config[$Section] = [ordered]@{} }
    $list = @($config[$Section].Contains($Name) ? $config[$Section][$Name] : @())
    if ($list -contains $Item) { return $false }
    $config[$Section][$Name] = @($list + $Item)
    return $true
}

function Select-RemainingList {
    # Returns the list without $Item (case-insensitive), or Changed = $false when it wasn't present.
    param([string] $Section, [string] $Name, [string] $Item)
    if (-not $config.Contains($Section) -or -not $config[$Section].Contains($Name)) {
        return [pscustomobject]@{ Changed = $false; Items = @() }
    }
    $list = @($config[$Section][$Name])
    $kept = @($list | Where-Object { $_ -ne $Item })
    return [pscustomobject]@{ Changed = ($kept.Count -ne $list.Count); Items = @($kept) }
}

$changed = $true
$summary = switch ($Change) {
    'mode' {
        $before = $config['mode']
        $changed = $before -cne $Mode
        $config['mode'] = $Mode
        "Change $Client from $before to $Mode"
    }
    'playbook' {
        $known = @((Join-Path $Root "playbooks/$Value.json"), (Join-Path $Root "clients/$Client/playbooks/$Value.json")) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
        if ($Value -cnotmatch '^[a-z][a-z0-9]*(-[a-z0-9]+)*$' -or $Value -eq 'catalog' -or -not $known) {
            $ids = @(Get-ChildItem -Path (Join-Path $Root 'playbooks') -Filter '*.json' | Where-Object Name -NE 'catalog.json' | ForEach-Object BaseName)
            throw "There's no playbook called '$Value'. Playbooks: $($ids -join ', ')."
        }
        if (-not $config.Contains('playbooks')) {
            # Next to quickWins, where a reader would look for it.
            $ordered = [ordered]@{}
            foreach ($key in $config.Keys) {
                $ordered[$key] = $config[$key]
                if ($key -eq 'quickWins') { $ordered['playbooks'] = [ordered]@{} }
            }
            if (-not $ordered.Contains('playbooks')) { $ordered['playbooks'] = [ordered]@{} }
            $config = $ordered
        }
        $before = $config['playbooks'].Contains($Value) ? $config['playbooks'][$Value] : 'Off'
        $changed = $before -cne $Mode
        $config['playbooks'][$Value] = $Mode
        "Set playbook $Value to $Mode for $Client (it was $before)"
    }
    'allow-domain' {
        $Value = $Value.ToLowerInvariant()
        # A bare suffix such as com or com.au would switch blocking off for most of the internet.
        if ($Value.Length -gt 253 -or $Value -notmatch '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$' -or $Value -match '^(com|co|net|org|gov|edu|ac)\.[a-z]{2}$') {
            throw "'$Value' isn't a domain that can be allowed. Use the full name, for example partner.example."
        }
        if ($Value -in $sharedHosts) {
            throw "Anyone can get a site under $Value, so allowing it would allow phishing pages too. Give the full name of the one you mean, for example partner.$Value."
        }
        $changed = Add-ToList -Section 'allowlist' -Name 'domains' -Item $Value
        "Never block $Value for $Client"
    }
    'remove-allow-domain' {
        $Value = $Value.ToLowerInvariant()
        $remaining = Select-RemainingList -Section 'allowlist' -Name 'domains' -Item $Value
        $changed = $remaining.Changed
        if ($changed) { $config['allowlist']['domains'] = @($remaining.Items) }
        "Stop allowing domain $Value for $Client"
    }
    'allow-ip' {
        $parts = $Value.Split('/')
        if ($parts.Count -gt 2) { throw "'$Value' isn't an IP address or range." }
        $address = $parts[0]
        $bits = $parts.Count -eq 2 ? $parts[1] : $null
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip) -or ($null -ne $bits -and $bits -notmatch '^\d{1,3}$')) {
            throw "'$Value' isn't an IP address or range."
        }
        $v4 = $ip.AddressFamily -eq 'InterNetwork'
        if ($v4 -and ($address -notmatch '^(\d{1,3}\.){3}\d{1,3}$' -or $address -match '(^|\.)0\d')) {
            throw "'$Value' isn't an IP address or range."
        }
        $size = $null -eq $bits ? ($v4 ? 32 : 128) : [int]$bits
        if ($size -gt ($v4 ? 32 : 128)) { throw "'$Value' isn't an IP address or range." }
        if ($ip.IsIPv4MappedToIPv6) {
            if ($size -lt 112) { throw "$Value is too wide to allow. IPv4-mapped ranges must be /112 or narrower (equivalent to IPv4 /16)." }
        }
        elseif ($size -lt ($v4 ? 16 : 32)) { throw "$Value is too wide to allow. The widest is $($v4 ? '/16' : '/32')." }
        $changed = Add-ToList -Section 'allowlist' -Name 'ipRanges' -Item $Value
        "Never block $Value for $Client"
    }
    'remove-allow-ip' {
        $remaining = Select-RemainingList -Section 'allowlist' -Name 'ipRanges' -Item $Value
        $changed = $remaining.Changed
        if ($changed) { $config['allowlist']['ipRanges'] = @($remaining.Items) }
        "Stop allowing IP or range $Value for $Client"
    }
    'allow-file' {
        $Value = $Value.ToLowerInvariant()
        if ($Value -notmatch '^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$') { throw "'$Value' isn't an MD5, SHA-1 or SHA-256 hash." }
        $changed = Add-ToList -Section 'allowlist' -Name 'fileHashes' -Item $Value
        "Never block file $Value for $Client"
    }
    'remove-allow-file' {
        $Value = $Value.ToLowerInvariant()
        $remaining = Select-RemainingList -Section 'allowlist' -Name 'fileHashes' -Item $Value
        $changed = $remaining.Changed
        if ($changed) { $config['allowlist']['fileHashes'] = @($remaining.Items) }
        "Stop allowing file $Value for $Client"
    }
    'protect-user' {
        if ($Value -notmatch '^[^@\s]+@[^@\s]+$' -or $Value -match '^[*?]+@[*?.]+$') {
            throw "'$Value' must look like a sign-in name, and can use *, for example svc-*@contoso.com. It can't match everyone."
        }
        # *@contoso.com is everyone, for a client called Contoso: the kit would never act on a user again.
        $before = $Value.Split('@')[0]
        if ($before -match '[*?]' -and ($before -replace '[*?]', '').Length -lt 3) {
            throw "'$Value' matches too many people. Give at least 3 characters before the @ besides * and ?, for example svc-*@contoso.com. It can't match everyone."
        }
        $changed = Add-ToList -Section 'protectedIdentities' -Name 'upnPatterns' -Item $Value
        "Never act on users matching $Value for $Client"
    }
    'remove-protect-user' {
        $remaining = Select-RemainingList -Section 'protectedIdentities' -Name 'upnPatterns' -Item $Value
        $changed = $remaining.Changed
        if ($changed) { $config['protectedIdentities']['upnPatterns'] = @($remaining.Items) }
        "Stop protecting users matching $Value for $Client"
    }
    'protect-device' {
        if ($Value -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$') { throw "'$Value' isn't a device name or Defender machine ID." }
        $changed = Add-ToList -Section 'protectedDevices' -Name 'devices' -Item $Value
        "Never act on device $Value for $Client"
    }
    'remove-protect-device' {
        $remaining = Select-RemainingList -Section 'protectedDevices' -Name 'devices' -Item $Value
        $changed = $remaining.Changed
        if ($changed) { $config['protectedDevices']['devices'] = @($remaining.Items) }
        "Stop protecting device $Value for $Client"
    }
    'known-benign' {
        if ($Value.Length -gt 300) { throw "'$Value' is too long (maximum 300 characters)." }
        if (($Value -replace '[*?\s]', '').Length -lt 6) { throw "'$Value' is too general. It must have at least 6 characters besides * and ?." }
        if ($Value.StartsWith('*') -and $Value.EndsWith('*')) { throw "'$Value' matches anywhere in an alert's name, which is too broad. Give the start or the end of the name exactly." }
        if ($Owner -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw 'A known-benign rule needs an owner (an email address), who answers for it.' }
        if (-not $config.Contains('noiseReduction')) { $config['noiseReduction'] = [ordered]@{} }
        $rules = @($config['noiseReduction'].Contains('knownBenign') ? $config['noiseReduction']['knownBenign'] : @())
        $changed = @($rules | Where-Object { ($_['alertNamePattern'] ?? $_['titlePattern']) -eq $Value }).Count -eq 0
        if ($changed) {
            $today = (Get-Date).ToUniversalTime().Date
            $config['noiseReduction']['knownBenign'] = @($rules + [ordered]@{
                    name             = $Value.Length -le 100 ? $Value : $Value.Substring(0, 100)
                    alertNamePattern = $Value
                    owner            = $Owner
                    addedOn          = $today.ToString('yyyy-MM-dd')
                    reviewBy         = $today.AddDays($ReviewInDays).ToString('yyyy-MM-dd')
                })
        }
        "Treat '$Value' alerts as known benign for $Client"
    }
    'renew-known-benign' {
        if ($Owner -and $Owner -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
            throw 'Owner must be an email address, or leave it empty to keep the current owner.'
        }
        $rules = @($config.Contains('noiseReduction') -and $config['noiseReduction'].Contains('knownBenign') ? $config['noiseReduction']['knownBenign'] : @())
        $matched = @($rules | Where-Object { ($_['alertNamePattern'] ?? $_['titlePattern']) -eq $Value -or $_['name'] -eq $Value })
        if ($matched.Count -eq 0) {
            throw "There's no known-benign rule matching '$Value' for $Client."
        }
        $newReviewBy = (Get-Date).ToUniversalTime().Date.AddDays($ReviewInDays).ToString('yyyy-MM-dd')
        $changed = $false
        foreach ($rule in $matched) {
            if ($rule['reviewBy'] -cne $newReviewBy) {
                $rule['reviewBy'] = $newReviewBy
                $changed = $true
            }
            if ($Owner -and $rule['owner'] -cne $Owner) {
                $rule['owner'] = $Owner
                $changed = $true
            }
        }
        "Renew known-benign rule '$Value' for $Client until $newReviewBy"
    }
    'remove-known-benign' {
        if ($config.Contains('noiseReduction') -and $config['noiseReduction'].Contains('knownBenign')) {
            $rules = @($config['noiseReduction']['knownBenign'])
            $kept = @($rules | Where-Object { ($_['alertNamePattern'] ?? $_['titlePattern']) -ne $Value -and $_['name'] -ne $Value })
            $changed = $kept.Count -ne $rules.Count
            if ($changed) { $config['noiseReduction']['knownBenign'] = @($kept) }
        }
        else {
            $changed = $false
        }
        "Stop treating '$Value' alerts as known benign for $Client"
    }
}

if (-not $changed) {
    return [pscustomobject]@{ Changed = $false; Summary = "Nothing to do. Already done: $summary"; Path = $path }
}

$problems = @(Get-SoarSchemaProblem -Json (ConvertTo-Json -InputObject $config -Depth 30) -SchemaPath (Join-Path $Root 'schemas/soar.config.schema.json'))
if ($problems.Count -gt 0) {
    throw "That would leave clients/$Client/soar.config.json invalid, so nothing was changed: $($problems -join ' ')"
}
if ($PSCmdlet.ShouldProcess("clients/$Client/soar.config.json", $summary)) {
    Write-SoarJson -Path $path -Value $config
}
return [pscustomobject]@{ Changed = $true; Summary = $summary; Path = $path }
