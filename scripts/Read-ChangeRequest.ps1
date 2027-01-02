#Requires -Version 7.4
<#
.SYNOPSIS
    Turns a filled-in "SOAR change" issue form into parameters for Set-SoarConfig.ps1.
.DESCRIPTION
    GitHub renders an issue form as Markdown: a "### Question" heading, then the answer. This reads the answers and
    maps the choices onto Set-SoarConfig.ps1's parameters. The text is untrusted: it's only ever compared with known
    choices or passed on as a parameter value, never run or put into a command line.
.PARAMETER Body
    The issue body.
.OUTPUTS
    A hashtable to splat onto Set-SoarConfig.ps1.
#>
[CmdletBinding()]
[OutputType([hashtable])]
param(
    [Parameter(Mandatory)]
    [string] $Body
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The wording in .github/ISSUE_TEMPLATE/soar-change.yml. ChangeRequest.Tests.ps1 checks they match.
$changes = @{
    'Change how a playbook runs'              = 'playbook'
    'Change the client''s overall mode'       = 'mode'
    'Never block a domain'                    = 'allow-domain'
    'Stop allowing a domain'                  = 'remove-allow-domain'
    'Never block an IP address or range'      = 'allow-ip'
    'Stop allowing an IP address or range'    = 'remove-allow-ip'
    'Never block a file'                      = 'allow-file'
    'Stop allowing a file'                    = 'remove-allow-file'
    'Never act on certain users'              = 'protect-user'
    'Stop protecting certain users'           = 'remove-protect-user'
    'Never act on a device'                   = 'protect-device'
    'Stop protecting a device'                = 'remove-protect-device'
    'Close a known-benign incident by itself' = 'known-benign'
    'Renew a known-benign rule'               = 'renew-known-benign'
    'Stop closing a known-benign incident'    = 'remove-known-benign'
}

$answers = @{}
foreach ($section in [regex]::Split($Body.Replace("`r`n", "`n").Replace("`r", "`n"), '(?m)^### ') | Where-Object { $_.Trim() }) {
    $heading, $text = $section -split "`n", 2
    $text = "$text".Trim()
    # The first answer wins, so text pasted into a later box can't replace an earlier one.
    if (-not $answers.ContainsKey($heading.Trim())) { $answers[$heading.Trim()] = $text -eq '_No response_' ? '' : $text }
}

function Get-Answer {
    param([string] $Question)
    if (-not $answers.ContainsKey($Question)) { throw "The form has no answer for '$Question'. Use the SOAR change form." }
    return $answers[$Question]
}

$choice = Get-Answer 'What do you want to change?'
if (-not $changes.ContainsKey($choice)) { throw "'$choice' isn't a change this form can make." }

$client = Get-Answer 'Client'
if (-not $client) { throw 'The form has no client. Fill in the Client field.' }
if ($client.Contains("`n")) { throw 'The client must be one line.' }
$result = @{ Client = $client; Change = $changes[$choice] }
$value = Get-Answer 'Value'
if ($value) {
    if ($value.Contains("`n")) { throw 'The value must be one line.' }
    $result.Value = $value
}
$mode = Get-Answer 'Mode'
if ($mode -and $mode -ne 'Not needed') {
    if ($mode.Contains("`n")) { throw 'The mode must be one line.' }
    # "DryRun: say what it would do" -> DryRun
    $result.Mode = ($mode -split ':', 2)[0].Trim()
}
$owner = Get-Answer 'Owner'
if ($owner) {
    if ($owner.Contains("`n")) { throw 'The owner must be one line.' }
    $result.Owner = $owner
}
return $result
