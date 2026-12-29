#Requires -Version 7.4
<#
.SYNOPSIS
    Validates every clients/*/soar.config.json against schemas/soar.config.schema.json (DESIGN.md 12).
.DESCRIPTION
    Read-only. Exits 1 if any file fails, so CI fails on a typo in a protected-group ID rather than the guard
    failing closed in production. Also refuses:
      - a network too small for its tier, or tier none, which leaves the endpoints public, outside a test tenant;
      - a client folder whose name doesn't match its "client" value;
      - a template value left in a client config: the all-zero GUID, the word REPLACE, or a contoso or
        example.com address. Each one is listed by its JSON path, so a new client sees everything left to fill
        in at once. clients/_template is exempt (it is the placeholder file);
      - a value the responder can't read, or reads as something else. It would skip an address range or a domain like
        *.acme.example, so something meant to be on the allowlist could be blocked. It would take 24:00:00 for 24 days.
        A date or duration that doesn't exist stops it from starting work on any incident.
    Also refuses a client's params.<environment>.bicepparam that was copied from an older template and doesn't read a
    setting the template reads now: the setting would be accepted and do nothing.
    An environment whose release.json names an older release is compared with that release, when its tag is in the checkout:
    the deployment uses that release's schema and main.bicep, and stops at anything they don't know.
    Also checks clients/*/release.json against schemas/release.schema.json, and that a client with two environments says
    which one handles incidents.
.PARAMETER Root
    Repo root. Defaults to the parent of this script's folder.
.PARAMETER Client
    Check one client folder only.
.EXAMPLE
    pwsh scripts/Test-ClientConfig.ps1
.EXAMPLE
    pwsh scripts/Test-ClientConfig.ps1 -Client acme     # what's still to fill in for a new client
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Operator-facing console output; data goes to the pipeline.')]
[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),

    [ValidatePattern('^[a-z0-9_][a-z0-9-]{1,30}$')]
    [string] $Client
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

# Values that only ever come from clients/_template. A real client config holding one is unfinished.
$placeholderPatterns = [ordered]@{
    'the all-zero GUID'          = '00000000-0000-0000-0000-000000000000'
    'a REPLACE marker'           = '(?i)replace'
    'a contoso address'          = '(?i)contoso'
    'an example.com placeholder' = '(?i)(^|[@.])example\.com$'
}

# Same credential patterns ConvertTo-AppSettings.ps1 rejects, applied to the whole config (including deployment and
# network) and release.json so a secret fails PR validation immediately without ever printing the value.
$secretValuePatterns = [ordered]@{
    'a JWT'                  = '\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.'
    'a SAS signature'        = '(?i)[?&]sig=[^&\s]+'
    'a storage or bus key'   = '(?i)\b(AccountKey|SharedAccessKey|SharedAccessSignature)='
    'a private key'          = '-----BEGIN [A-Z ]*PRIVATE KEY-----'
    'an Entra client secret' = '\b[A-Za-z0-9_.~-]{3}\dQ~[A-Za-z0-9_.~-]{31,34}\b'
    'a GitHub token'         = '\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b'
}
$keyVaultReference = '(?i)^@Microsoft\.KeyVault\((SecretUri=https://[a-z0-9-]+\.(vault|managedhsm)\.(azure\.net|usgovcloudapi\.net|azure\.cn)/secrets/[a-z0-9-]+(/[a-z0-9-]+)?/?|VaultName=[a-z0-9-]+;SecretName=[a-z0-9-]+(;SecretVersion=[a-z0-9-]+)?)\)$'

function Find-SecretValue {
    # Walks parsed JSON and reports any string that looks like a credential, naming the JSON path and kind only.
    param([object] $Node, [string] $Path)

    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            if ($key -eq '$schema') { continue }
            Find-SecretValue -Node $Node[$key] -Path ($Path ? "$Path.$key" : $key)
        }
        return
    }
    if ($Node -is [System.Collections.IList] -and $Node -isnot [string]) {
        for ($i = 0; $i -lt $Node.Count; $i++) {
            Find-SecretValue -Node $Node[$i] -Path "$Path[$i]"
        }
        return
    }
    if ($Node -is [string] -and $Node -notmatch $keyVaultReference) {
        foreach ($kind in $secretValuePatterns.Keys) {
            if ($Node -match $secretValuePatterns[$kind]) {
                "$Path looks like $kind. Client config holds IDs only, never secrets"
                return
            }
        }
    }
}

# As Soar.Core's EntityValidator reads it, and a test checks that. The responder leaves out an address it can't read.
$emailPattern = '^(?=.{1,256}$)[A-Za-z0-9!#$%&''*+/=?^_`{|}~.-]{1,64}@(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$'

function Find-Placeholder {
    # Walks the parsed JSON and returns "path: value (kind)" for every string that is still a template value.
    param([object] $Node, [string] $Path)

    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            if ($key -eq '$schema') { continue }
            Find-Placeholder -Node $Node[$key] -Path ($Path ? "$Path.$key" : $key)
        }
        return
    }
    if ($Node -is [System.Collections.IList] -and $Node -isnot [string]) {
        for ($i = 0; $i -lt $Node.Count; $i++) {
            Find-Placeholder -Node $Node[$i] -Path "$Path[$i]"
        }
        return
    }
    if ($Node -is [string]) {
        foreach ($kind in $placeholderPatterns.Keys) {
            if ($Node -match $placeholderPatterns[$kind]) {
                "$Path = '$Node' ($kind)"
                return
            }
        }
    }
}

function Test-AddressRange {
    # As Soar.Core's IpRange reads it: a whole address, and a prefix that fits it.
    param([string] $Value)

    $address, $bits = $Value -split '/', 2
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip)) { return $false }
    $v4 = $ip.AddressFamily -eq 'InterNetwork'
    if ($v4 -and $address -notmatch '^((0|[1-9]\d{0,2})\.){3}(0|[1-9]\d{0,2})$') { return $false }
    return $null -eq $bits -or ($bits -match '^\d{1,3}$' -and [int]$bits -le ($v4 ? 32 : 128))
}

function Test-Schedule {
    # Six fields, as the timer reads them: second, minute, hour, day, month, day of the week.
    param([string] $Value)

    $limits = @(0, 59), @(0, 59), @(0, 23), @(1, 31), @(1, 12), @(0, 6)
    $names = '', '', '', '', 'jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec', 'sun|mon|tue|wed|thu|fri|sat'
    $fields = @($Value -split ' ')
    if ($fields.Count -ne 6) { return $false }
    for ($i = 0; $i -lt 6; $i++) {
        $one = $names[$i] ? "(\d+|$($names[$i])[a-z]*)" : '\d+'
        foreach ($part in $fields[$i] -split ',') {
            if ($part -notmatch "^(\*|$one(-$one)?)(/[1-9]\d?)?$") { return $false }
            foreach ($number in [regex]::Matches(($part -split '/')[0], '\d+')) {
                if ([int]$number.Value -lt $limits[$i][0] -or [int]$number.Value -gt $limits[$i][1]) { return $false }
            }
        }
    }
    return $true
}

function Find-InvisibleText {
    # "path: value" for text with a character nobody sees in it. Names copied from Teams or Word often have one, and then a
    # protected account or an allowed domain matches nothing.
    param([object] $Node, [string] $Path)

    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) { Find-InvisibleText -Node $Node[$key] -Path ($Path ? "$Path.$key" : $key) }
    }
    elseif ($Node -is [System.Collections.IList]) {
        for ($i = 0; $i -lt $Node.Count; $i++) { Find-InvisibleText -Node $Node[$i] -Path "$Path[$i]" }
    }
    elseif ($Node -is [string] -and $Node -match '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}-[ ]]') {
        "$Path`: '$Node' has an invisible character in it (U+$('{0:X4}' -f [int]$Matches[0][0])), so it would never match. Type it again instead of pasting it"
    }
}

function Find-UnusableValue {
    # Values the schema allows and the responder can't use as they were meant. One line for each.
    param([System.Collections.IDictionary] $Config)

    $at = { param($Section, $Name) @(($Config[$Section] ?? @{})[$Name] | Where-Object { $null -ne $_ }) }

    foreach ($list in @('allowlist', 'ipRanges'), @('enrichment', 'vpnRanges')) {
        foreach ($range in & $at @list | Where-Object { -not (Test-AddressRange $_) }) {
            "$($list -join '.'): '$range' isn't an address or range, so it would be ignored. Write it like 203.0.113.10 or 10.8.0.0/16"
        }
    }
    foreach ($domain in & $at 'allowlist' 'domains' | Where-Object { $_ -notmatch '^\.?([A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.?$' }) {
        "allowlist.domains: '$domain' isn't a domain name, so it would be ignored. Write it like acme.example, which covers its subdomains too"
    }
    foreach ($item in @('approvals', 'highSeverityTimeout'), @('approvals', 'defaultTimeout'), @('noiseReduction', 'duplicateWindow'),
        @('noiseReduction', 'defaultDryRunPeriod'), @('phishing', 'copySearchWindow'), @('enrichment', 'signInLookback'), @('enrichment', 'relatedIncidentLookback')) {
        foreach ($duration in & $at @item | Where-Object { $_ -notmatch '^(\d{1,3}\.)?([01]\d|2[0-3]):[0-5]\d:[0-5]\d$' }) {
            "$($item -join '.'): '$duration' isn't a duration. Write hours, minutes and seconds up to 23:59:59, with whole days in front: 1.00:00:00 is one day"
        }
    }
    foreach ($rule in & $at 'noiseReduction' 'knownBenign') {
        # ConvertFrom-Json has already turned a date with a time into a date. What's still text is a plain date, or wrong.
        foreach ($name in 'addedOn', 'reviewBy', 'dryRunUntil' | Where-Object { $rule[$_] -is [string] }) {
            $date = [DateTimeOffset]::MinValue
            if (-not [DateTimeOffset]::TryParse($rule[$name], [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
                "known-benign rule '$($rule['name'])': $name '$($rule[$name])' isn't a date that exists"
            }
        }
    }
    foreach ($list in @('onCall', 'emailTo'), @('report', 'emailTo'), @('deployment', 'alertEmailAddresses')) {
        foreach ($address in & $at @list | Where-Object { $_ -notmatch $emailPattern }) {
            "$($list -join '.'): '$address' isn't an email address the kit can send to, so nobody would get it. Write only the address, like soc@acme.example"
        }
    }
    foreach ($account in & $at 'deployment' 'breakGlassAccounts' | Where-Object { $_ -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$' -and $_ -notmatch $script:SoarGuidPattern }) {
        "deployment.breakGlassAccounts: '$account' isn't a sign-in name or an object ID, so nobody would hear about that account signing in"
    }
    # network.bicep carves fixed subnets out of it, and strict needs two more for the firewall.
    $network = $Config['network'] ?? @{}
    if ($network['tier'] -eq 'none' -and $network['testTenant'] -ne $true) {
        "network.tier: none leaves the responder, its storage and Key Vault open to the internet, with only sign-in in front. It's for a test tenant. Use standard or strict, or set network.testTenant to true if this is one"
    }
    if ($network['tier'] -in 'standard', 'strict') {
        $space = [string]$network['addressSpace']
        $widest = $network['tier'] -eq 'strict' ? 23 : 24
        $range = [System.Net.IPNetwork]::new([System.Net.IPAddress]::Any, 0)
        if (-not (Test-AddressRange $space) -or -not [System.Net.IPNetwork]::TryParse($space, [ref]$range) -or "$($range.BaseAddress)" -ne ($space -split '/')[0]) {
            "network.addressSpace: '$space' isn't a range Azure accepts. It must start at the first address of the range, like 10.250.0.0/$widest"
        }
        elseif ($range.PrefixLength -gt $widest) {
            "network.addressSpace: $space is too small. The $($network['tier']) tier needs /$widest or larger"
        }
    }
    $zone = $null
    foreach ($id in & $at 'businessHours' 'timeZone' | Where-Object { -not [TimeZoneInfo]::TryFindSystemTimeZoneById($_, [ref]$zone) }) {
        "businessHours.timeZone: '$id' isn't a time zone, so every hour would count as business hours. Write it like Australia/Sydney"
    }
    $hours = $Config['businessHours'] ?? @{}
    if ($hours['start'] -and $hours['end'] -and $hours['start'] -ge $hours['end']) {
        "businessHours: start $($hours['start']) isn't before end $($hours['end']), so every hour would count as business hours"
    }
    foreach ($schedule in & $at 'report' 'schedule' | Where-Object { -not (Test-Schedule $_) }) {
        "report.schedule: '$schedule' isn't a schedule, so there would be no weekly report. Second, minute, hour, day, month, day of the week, in UTC: 0 0 22 * * 0"
    }
}

function Get-ParameterLine {
    # name -> value of each "param x = y" in the text of a .bicepparam.
    param([string] $Text)

    $found = [ordered]@{}
    foreach ($m in [regex]::Matches($Text, '(?m)^param[ \t]+(\w+)[ \t]*=[ \t]*(.*?)[ \t\r]*$')) { $found[$m.Groups[1].Value] = $m.Groups[2].Value }
    return $found
}

function Get-ReleaseVersion {
    # environment -> the release it runs, from release.json. Empty for a client that's deployed by hand.
    param([System.IO.DirectoryInfo] $Folder)

    $versions = @{}
    $path = Join-Path $Folder.FullName 'release.json'
    if ($Folder.Name -ne '_template' -and (Test-Path -LiteralPath $path)) {
        # What's wrong with the file itself is said further down.
        $environments = try { (Read-SoarJson -Path $path)['environments'] } catch { $null }
        if ($environments -is [System.Collections.IDictionary]) {
            foreach ($name in $environments.Keys) { $versions[$name] = $environments[$name] -is [System.Collections.IDictionary] ? [string]$environments[$name]['version'] : '' }
        }
    }
    return $versions
}

function Find-WrongParameterFile {
    # A parameter file has to fit the release it's deployed with: that release's main.bicep refuses a parameter it doesn't
    # know, and one that's missing makes it ignore what soar.config.json says. Without a release, or when its tag isn't in
    # this checkout, that's the release in this folder. During a deployment the template can be newer than that one.
    param([System.IO.DirectoryInfo] $Folder, [hashtable] $Versions)

    if ($Folder.Name -eq '_template') { return }
    foreach ($file in Get-ChildItem -LiteralPath $Folder.FullName -Filter 'params.*.bicepparam') {
        $release = $Versions[$file.Name.Split('.')[1]]
        $template = Get-SoarReleaseFile -Root $Root -Release $release -Path "clients/_template/$($file.Name)"
        $bicep = Get-SoarReleaseFile -Root $Root -Release $release -Path 'infra/main.bicep'
        $here = -not ($template -and $bicep)
        if ($here) {
            $paths = (Join-Path $clientsDir "_template/$($file.Name)"), (Join-Path $Root 'infra/main.bicep')
            if ($paths | Where-Object { -not (Test-Path -LiteralPath $_) }) { continue }
            $template, $bicep = $paths | ForEach-Object { Get-Content -LiteralPath $_ -Raw }
        }
        $known = @([regex]::Matches($bicep, '(?m)^param[ \t]+(\w+)') | ForEach-Object { $_.Groups[1].Value })
        $now = Get-ParameterLine $template
        $theirs = Get-ParameterLine (Get-Content -LiteralPath $file.FullName -Raw)
        $copy = $here ? "Copy the file from clients/_template again: there's nothing in it to edit" :
            "Use the file from that release, there's nothing in it to edit: git show ${release}:clients/_template/$($file.Name) > clients/$($Folder.Name)/$($file.Name)"
        $missing = @($now.Keys | Where-Object { $_ -in $known -and -not $theirs.Contains($_) -and $now[$_] -match '\b(config|deployment|network)\b' })
        if ($missing.Count -gt 0) {
            "$($file.Name) is from an older template and doesn't read $($missing -join ', '), so what soar.config.json says about that is ignored. $copy"
        }
        $unknown = @($here ? @() : ($theirs.Keys | Where-Object { $_ -notin $known }))
        if ($unknown.Count -gt 0) {
            "$($file.Name) sets $($unknown -join ', '), which $release doesn't know, so that deployment would stop. $copy"
        }
    }
}

function Find-UnknownName {
    # Dotted paths of the names in a config that a schema doesn't have.
    param([object] $Node, [object] $Schema, [string] $Path)

    if ($Node -isnot [System.Collections.IDictionary] -or $Schema -isnot [System.Collections.IDictionary] -or -not $Schema['properties']) { return }
    foreach ($key in $Node.Keys) {
        $at = $Path ? "$Path.$key" : $key
        if ($Schema.properties.Contains($key)) { Find-UnknownName -Node $Node[$key] -Schema $Schema.properties[$key] -Path $at }
        elseif ($Schema['additionalProperties'] -eq $false) { $at }
    }
}

function Find-NewerSetting {
    # The deployment checks soar.config.json with the schema of the release it deploys, which can be an older one: pilot runs
    # ahead of production, updates can be paused, and somebody can go back a release.
    param([string] $Json, [hashtable] $Versions)

    foreach ($name in $Versions.Keys | Sort-Object) {
        $text = Get-SoarReleaseFile -Root $Root -Release $Versions[$name] -Path 'schemas/soar.config.schema.json'
        if (-not $text) { continue }
        $file = New-TemporaryFile
        try {
            Set-Content -LiteralPath $file -Value $text
            $problems = @(Get-SoarSchemaProblem -Json $Json -SchemaPath $file)
        }
        finally { Remove-Item -LiteralPath $file }
        if ($problems.Count -eq 0) { continue }
        $unknown = @(Find-UnknownName -Node ($Json | ConvertFrom-Json -AsHashtable) -Schema ($text | ConvertFrom-Json -AsHashtable) -Path '')
        $what = $unknown.Count -gt 0 ? "doesn't know $($unknown -join ', ')" : "can't use this config: $($problems -join ' ')"
        "$name runs $($Versions[$name]), which $what, so its next deployment would stop. Leave that out until $name runs a release that has it"
    }
}

$schema = Join-Path $Root 'schemas/soar.config.schema.json'
$clientsDir = Join-Path $Root 'clients'
$searchRoot = $Client ? (Join-Path $clientsDir $Client) : $clientsDir
if ($Client -and -not (Test-Path -LiteralPath (Join-Path $searchRoot 'soar.config.json'))) {
    Write-Host "No clients/$Client/soar.config.json. Start with: cp -r clients/_template clients/$Client"
    exit 1
}
$files = @(Get-ChildItem -Path $searchRoot -Filter 'soar.config.json' -Recurse)
$failed = 0

foreach ($file in $files) {
    $folder = $file.Directory.Name
    $json = Get-Content -Path $file.FullName -Raw
    $parsed = try { $json | ConvertFrom-Json -AsHashtable } catch { $null }
    $secrets = @(if ($null -ne $parsed) { Find-SecretValue $parsed '' })
    if ($secrets.Count -gt 0) {
        # Stop before any validator that quotes field values (invisible-char, unusable-value, placeholder) so a secret is never printed to logs.
        $failed++
        Write-Host "FAIL  $($file.FullName)"
        $secrets | ForEach-Object { Write-Host "      $_" }
        continue
    }

    $problems = @(Get-SoarSchemaProblem -Json $json -SchemaPath $schema)
    $valid = $problems.Count -eq 0

    # Here rather than in the schema, which can only say it in a way that shows up next to every other mistake.
    if ($valid) {
        foreach ($rule in @(($parsed['noiseReduction'] ?? @{})['knownBenign'] | Where-Object { $_ })) {
            $patterns = @('alertNamePattern', 'titlePattern' | Where-Object { $rule.Contains($_) })
            if ($patterns.Count -ne 1) {
                $valid = $false
                $problems += "known-benign rule '$($rule['name'])' " + ($patterns.Count -eq 0 ? "needs an alertNamePattern: the name of the alert it's about" : 'has both alertNamePattern and titlePattern. Remove titlePattern, the old name')
            }
        }
    }

    if ($valid) {
        $unusable = @(Find-InvisibleText $parsed '') + @(Find-UnusableValue $parsed)
        $problems += $unusable
        $valid = $unusable.Count -eq 0
    }

    if ($valid -and $folder -ne '_template') {
        $config = $parsed
        if ($config.client -ne $folder) {
            $valid = $false
            $problems += "client '$($config.client)' does not match folder '$folder'"
        }
        $left = @(Find-Placeholder -Node $config -Path '')
        if ($left.Count -gt 0) {
            $valid = $false
            $problems += "$($left.Count) template value(s) still to fill in:"
            $problems += $left | ForEach-Object { "  $_" }
        }
        $versions = Get-ReleaseVersion $file.Directory
        $wrong = @(Find-WrongParameterFile $file.Directory $versions) + @(Find-NewerSetting $json $versions)
        if ($wrong.Count -gt 0) {
            $valid = $false
            $problems += $wrong
        }
    }

    if ($valid) {
        Write-Host "ok    $($file.FullName)"
    }
    else {
        $failed++
        Write-Host "FAIL  $($file.FullName)"
        $problems | ForEach-Object { Write-Host "      $_" }
    }
}

# Which release each client runs (docs/gitops.md). Optional: a client without the file is deployed by hand.
$releaseSchema = Join-Path $Root 'schemas/release.schema.json'
foreach ($file in @(Get-ChildItem -Path $searchRoot -Filter 'release.json' -Recurse)) {
    $json = Get-Content -Path $file.FullName -Raw
    $parsedRelease = try { $json | ConvertFrom-Json -AsHashtable } catch { $null }
    $releaseSecrets = @(if ($null -ne $parsedRelease) { Find-SecretValue $parsedRelease '' })
    if ($releaseSecrets.Count -gt 0) {
        $failed++
        Write-Host "FAIL  $($file.FullName)"
        $releaseSecrets | ForEach-Object { Write-Host "      $_" }
        continue
    }

    $problems = @(Get-SoarSchemaProblem -Json $json -SchemaPath $releaseSchema)
    if ($problems.Count -eq 0) {
        $environments = $parsedRelease.environments
        foreach ($name in $environments.Keys) {
            $follows = $environments[$name]['follows']
            if ($follows -and ($follows -eq $name -or -not $environments.Contains($follows))) {
                $problems += "$name follows '$follows', which isn't another environment in this file"
            }
            elseif ($follows) {
                $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $null = $seen.Add($name)
                $cursor = $follows
                while ($cursor -and $environments.Contains($cursor)) {
                    if (-not $seen.Add($cursor)) {
                        $problems += "$name is part of a follows cycle through '$cursor'"
                        break
                    }
                    $cursor = $environments[$cursor]['follows']
                }
            }
            if ($environments[$name]['version'] -and -not (Test-Path -LiteralPath (Join-Path $file.Directory.FullName "params.$name.bicepparam"))) {
                $problems += "$name has a version but there's no params.$name.bicepparam"
            }
        }

        # Two environments of one client share its Sentinel workspace.
        $deployed = @($environments.Keys | Where-Object { $environments[$_]['version'] })
        $configPath = Join-Path $file.Directory.FullName 'soar.config.json'
        if ($deployed.Count -gt 0 -and (Test-Path -LiteralPath $configPath)) {
            $config = Read-SoarJson -Path $configPath
            $owner = ($config['deployment'] ?? @{})['incidentsHandledBy']
            if ($deployed.Count -gt 1 -and -not $owner) {
                $problems += "$($deployed -join ' and ') both have a version, and read the same Sentinel workspace. Say which one gets the incidents: deployment.incidentsHandledBy in soar.config.json"
            }
            if ($owner -and $owner -notin $deployed) {
                $problems += "deployment.incidentsHandledBy is $owner, which has no version here, so nothing would handle incidents"
            }
            if ($deployed.Count -gt 1 -and ($config['network'] ?? @{})['centralPrivateDnsResourceGroupId']) {
                $problems += "$($deployed -join ' and ') can't both use the central private DNS zones: Azure Monitor private link allows one scope for each set of zones"
            }
        }
    }
    if ($problems.Count -eq 0) { Write-Host "ok    $($file.FullName)"; continue }
    $failed++
    Write-Host "FAIL  $($file.FullName)"
    $problems | ForEach-Object { Write-Host "      $_" }
}

if ($files.Count -eq 0) {
    Write-Host 'No client configs found.'
}

exit ($failed -gt 0 ? 1 : 0)
