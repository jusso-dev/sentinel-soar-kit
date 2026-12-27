#Requires -Version 7.4
<#
.SYNOPSIS
    Flattens clients/<name>/soar.config.json into Soar__* app settings for the responder Function app.
.DESCRIPTION
    Generic: walks whatever is in the file, so new config sections need no change here.

      Nested objects   Soar__protectedIdentities__groupId
      Arrays           Soar__allowlist__domains__0, __1, ... (arrays of objects: Soar__x__0__name)
      Booleans         "true" / "false"
      Numbers          invariant culture ("1.5", never "1,5")
      null             skipped, so the app's default applies
      Empty array/obj  skipped, so the app's default applies

    JSON property names are kept as they are (camelCase). .NET configuration binding is case-insensitive.

    Excluded: $schema, client, network and deployment (deploy-time only; Bicep reads them through the bicepparam), and
    playbooks (published separately by sync-playbooks.yml, so a change doesn't need a deployment).

    Secret check: config holds IDs, never secrets (DESIGN.md 12). The script fails, naming the key but never
    printing the value, when:
      - a string value sits under a key whose name says it's a secret. Keys are split into camelCase words; the
        key is refused when any word is password/passwd/pwd/passphrase/secret(s)/credential(s), or the last word
        is key(s)/token(s)/signature/sas, or the name contains "connectionstring". So "apiKey" and "clientSecret"
        are refused; "keyVaultName" and "tokenLifetimeMinutes" are not.
      - any string value looks like a credential: a JWT, a SAS signature (sig=), an AccountKey= or
        SharedAccessKey= connection string, a PEM private key, an Entra client secret or a GitHub token.
    Booleans and numbers are never treated as secrets ("forcePasswordChangeWithoutRiskPolicy": true is fine).
    A Key Vault reference ("@Microsoft.KeyVault(SecretUri=...)") is allowed under any key: that is how secrets
    reach the app (DESIGN.md 9.1).
.PARAMETER ConfigPath
    Path to soar.config.json.
.PARAMETER Client
    Client folder name; resolves clients/<Client>/soar.config.json under -Root. Use instead of -ConfigPath.
.PARAMETER Root
    Repo root used with -Client. Defaults to the parent of this script's folder.
.PARAMETER Prefix
    Section name. Default Soar (SoarOptions.SectionName).
.PARAMETER Exclude
    Top-level properties to leave out.
.PARAMETER AsJson
    Emit one JSON object ({"Soar__mode": "DryRun", ...}), the shape main.bicep's soarAppSettings param takes.
.OUTPUTS
    An ordered hashtable of name -> string, sorted by name, or a JSON string with -AsJson.
.EXAMPLE
    pwsh scripts/ConvertTo-AppSettings.ps1 -Client <client> -AsJson > soar-app-settings.json
#>
[CmdletBinding(DefaultParameterSetName = 'Path')]
[OutputType([System.Collections.Specialized.OrderedDictionary], [string])]
param(
    [Parameter(Mandatory, ParameterSetName = 'Path')]
    [string] $ConfigPath,

    [Parameter(Mandatory, ParameterSetName = 'Client')]
    [ValidatePattern('^[a-z0-9_][a-z0-9-]{1,30}$')]
    [string] $Client,

    [Parameter(ParameterSetName = 'Client')]
    [string] $Root = (Join-Path $PSScriptRoot '..'),

    [ValidatePattern('^[A-Za-z][A-Za-z0-9]*$')]
    [string] $Prefix = 'Soar',

    [string[]] $Exclude = @('$schema', 'client', 'network', 'deployment', 'playbooks'),

    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$invariant = [System.Globalization.CultureInfo]::InvariantCulture
$alwaysSecretWords = @('password', 'passwd', 'pwd', 'passphrase', 'secret', 'secrets', 'credential', 'credentials')
$lastWordSecret = @('key', 'keys', 'token', 'tokens', 'signature', 'sas')
$secretValuePatterns = [ordered]@{
    'a JWT'                    = '\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.'
    'a SAS signature'          = '(?i)[?&]sig=[^&\s]+'
    'a storage or bus key'     = '(?i)\b(AccountKey|SharedAccessKey|SharedAccessSignature)='
    'a private key'            = '-----BEGIN [A-Z ]*PRIVATE KEY-----'
    'an Entra client secret'   = '\b[A-Za-z0-9_.~-]{3}\dQ~[A-Za-z0-9_.~-]{31,34}\b'
    'a GitHub token'           = '\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b'
}
$keyVaultReference = '(?i)^@Microsoft\.KeyVault\((SecretUri=https://[a-z0-9-]+\.(vault|managedhsm)\.(azure\.net|usgovcloudapi\.net|azure\.cn)/secrets/[a-z0-9-]+(/[a-z0-9-]+)?/?|VaultName=[a-z0-9-]+;SecretName=[a-z0-9-]+(;SecretVersion=[a-z0-9-]+)?)\)$'

function Split-KeyWord {
    param([string] $Name)
    # "apiKey" -> api, key; "SAS_TOKEN" -> sas, token; "keyVault2Name" -> key, vault2, name
    $spaced = [regex]::Replace($Name, '(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', ' ')
    return @($spaced -split '[\s_.\-]+' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
}

function Test-SecretKeyName {
    param([string] $Name)
    $words = @(Split-KeyWord $Name)
    if ($words.Count -eq 0) { return $false }
    if ($Name.ToLowerInvariant().Replace('_', '').Contains('connectionstring')) { return $true }
    if (@($words | Where-Object { $_ -in $alwaysSecretWords }).Count -gt 0) { return $true }
    return $words[-1] -in $lastWordSecret
}

function Assert-NotSecret {
    param([string] $Path, [string] $LeafName, [string] $Value)

    if ($Value -match $keyVaultReference) { return }
    if (Test-SecretKeyName $LeafName) {
        throw "Refusing '$Path': the key name looks like a secret. soar.config.json holds IDs only; put secrets in Key Vault and use a Key Vault reference (@Microsoft.KeyVault(SecretUri=...))."
    }
    foreach ($kind in $secretValuePatterns.Keys) {
        if ($Value -match $secretValuePatterns[$kind]) {
            throw "Refusing '$Path': the value looks like $kind. soar.config.json holds IDs only; put secrets in Key Vault."
        }
    }
}

function Assert-KeySegment {
    param([string] $Segment, [string] $Path)
    # App setting names on Linux plans allow letters, digits, '.' and '_'. "__" is our separator, so it can't
    # appear inside a segment.
    if ($Segment -notmatch '^[A-Za-z0-9_.]+$' -or $Segment.Contains('__')) {
        throw "Config key '$Path' can't be an app setting name (letters, digits, '.' and single '_' only)."
    }
}

function ConvertTo-SettingString {
    param([object] $Value)
    if ($Value -is [bool]) { return $Value ? 'true' : 'false' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [datetime]) { return $Value.ToString('o', $invariant) }
    if ($Value -is [System.IFormattable]) { return $Value.ToString($null, $invariant) }
    return [string]$Value
}

function Add-Setting {
    param(
        [System.Collections.Generic.Dictionary[string, string]] $Into,
        [string] $Name,
        [string] $LeafName,
        [object] $Value
    )

    if ($null -eq $Value) {
        Write-Verbose "Skipping $Name (null)"
        return
    }

    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value.Count -eq 0) { Write-Verbose "Skipping $Name (empty object)" }
        foreach ($key in $Value.Keys) {
            Assert-KeySegment -Segment $key -Path "$Name.$key"
            Add-Setting -Into $Into -Name "${Name}__$key" -LeafName $key -Value $Value[$key]
        }
        return
    }

    if ($Value -is [System.Collections.IList]) {
        if ($Value.Count -eq 0) { Write-Verbose "Skipping $Name (empty array)" }
        for ($i = 0; $i -lt $Value.Count; $i++) {
            # Array items inherit the array's name for the secret check: "apiKeys": ["..."] is refused.
            Add-Setting -Into $Into -Name "${Name}__$i" -LeafName $LeafName -Value $Value[$i]
        }
        return
    }

    $text = ConvertTo-SettingString $Value
    if ($Value -is [string]) {
        Assert-NotSecret -Path $Name -LeafName $LeafName -Value $text
    }
    if ($Into.ContainsKey($Name)) {
        throw "Duplicate app setting '$Name' (config keys differ only by case?)."
    }
    $Into[$Name] = $text
}

if ($PSCmdlet.ParameterSetName -eq 'Client') {
    $ConfigPath = Join-Path $Root "clients/$Client/soar.config.json"
}
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Config not found: $ConfigPath"
}

# Keep date-like strings as written. PowerShell 7.5+ would otherwise turn "2026-11-17T01:00:00Z" into a DateTime
# and change its text; 7.4 has no -DateKind, so it falls back to the default.
$fromJson = @{ AsHashtable = $true }
if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $fromJson.DateKind = 'String' }
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json @fromJson
if ($config -isnot [System.Collections.IDictionary]) {
    throw "$ConfigPath must contain a JSON object."
}

# Case-insensitive dictionary so "Mode" and "mode" collide loudly instead of producing two settings that the
# runtime would resolve unpredictably.
$flat = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($key in $config.Keys) {
    if ($key -in $Exclude) { continue }
    Assert-KeySegment -Segment $key -Path $key
    Add-Setting -Into $flat -Name "${Prefix}__$key" -LeafName $key -Value $config[$key]
}

$sorted = [ordered]@{}
foreach ($name in $flat.Keys | Sort-Object -Culture ([cultureinfo]::InvariantCulture)) {
    $sorted[$name] = $flat[$name]
}

if ($AsJson) {
    return ConvertTo-Json -InputObject $sorted -Depth 2
}
return $sorted
