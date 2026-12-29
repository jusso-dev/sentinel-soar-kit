#Requires -Version 7.4
<#
.SYNOPSIS
    Compares what Git says each client environment should run with what was last deployed there, and says what to do.
.DESCRIPTION
    Read-only. For each environment with a version in clients/*/release.json, the answer is one of:

      deploy     The release, the client's settings or its parameters changed since the last successful deployment, or a
                 later deployment failed and the change was taken back: it may have stopped partway.
      playbooks  Only JSON playbooks changed (or which ones are on). They can be published without a deployment.
      wait       A deployment for this environment is running or waiting for approval.
      failed     This exact state was tried last and failed. It isn't retried until something changes, or -Force.
      none       What's live matches Git, or this run is from an older commit than one that was already deployed.

    "Last deployed" comes from GitHub's own deployment records (Get-DeploymentState.ps1): the commit of the last
    successful job for the environment. Because it compares states, not events, a missed or failed run is picked up by
    the next scheduled one.
.PARAMETER DeploymentsPath
    JSON from Get-DeploymentState.ps1, covering <client>-<environment> and <client>-<environment>-playbooks.
.PARAMETER Client
    One client only.
.PARAMETER Force
    Deploy even when nothing changed, or when the same state failed last time. Never an older commit over a newer one.
.OUTPUTS
    One object per environment: Client, Environment, Version, Action and Reason.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $DeploymentsPath,

    [string] $Client,

    [switch] $Force,

    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoarCommon.ps1')

$inFlight = 'pending', 'queued', 'in_progress', 'waiting'
$deployments = Get-Content -LiteralPath $DeploymentsPath -Raw | ConvertFrom-Json -AsHashtable

function Get-GitFile {
    # A file at a commit, or $null when it wasn't there.
    param([string] $Commit, [string] $Path)
    $text = & git -C $Root show "${Commit}:$Path" 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    return $text -join "`n"
}

function Test-Commit {
    param([string] $Commit)
    & git -C $Root cat-file -e "$Commit^{commit}" 2>$null
    return $LASTEXITCODE -eq 0
}

function ConvertTo-Canonical {
    # Same content, same text, whatever the key order or formatting.
    param($Node)
    if ($Node -is [System.Collections.IDictionary]) {
        return '{' + (@($Node.Keys | Sort-Object -Culture ([cultureinfo]::InvariantCulture) | ForEach-Object { (ConvertTo-Json $_) + ':' + (ConvertTo-Canonical $Node[$_]) }) -join ',') + '}'
    }
    if ($Node -is [System.Collections.IList]) { return '[' + (@($Node | ForEach-Object { ConvertTo-Canonical $_ }) -join ',') + ']' }
    return ConvertTo-Json $Node -Compress
}

function ConvertFrom-Text {
    param([AllowNull()] [string] $Text)
    if (-not $Text) { return @{} }
    try { return $Text | ConvertFrom-Json -AsHashtable } catch { return @{ unreadable = $Text } }
}

function Get-WantedState {
    # What a commit says this environment should run, in two parts: what needs a deployment, and what doesn't.
    param([string] $Commit, [string] $Name, [string] $Environment)

    $config = ConvertFrom-Text (Get-GitFile -Commit $Commit -Path "clients/$Name/soar.config.json")
    $playbooks = $config['playbooks'] -is [System.Collections.IDictionary] ? $config['playbooks'] : @{}
    $config.Remove('playbooks')
    $release = ConvertFrom-Text (Get-GitFile -Commit $Commit -Path "clients/$Name/release.json")
    $version = $release['environments']?[$Environment]?['version']

    $content = foreach ($id in $playbooks.Keys | Where-Object { $playbooks[$_] -ne 'Off' } | Sort-Object) {
        $text = (Get-GitFile -Commit $Commit -Path "clients/$Name/playbooks/$id.json") ?? (Get-GitFile -Commit $Commit -Path "playbooks/$id.json")
        $playbook = ConvertFrom-Text $text
        # Tests aren't published, so changing one changes nothing that's live.
        $playbook.Remove('tests')
        "$id=$($playbooks[$id]):$(ConvertTo-Canonical $playbook)"
    }
    return [pscustomobject]@{
        Deployment = "$version|$(ConvertTo-Canonical $config)|$(Get-GitFile -Commit $Commit -Path "clients/$Name/params.$Environment.bicepparam")"
        Playbooks  = @($content) -join "`n"
    }
}

function Get-Newest {
    param([object[]] $Items, [string[]] $State)
    # By when it finished, not when it started: whatever finished last is what's live.
    return $Items | Where-Object { $_ -and ($State.Count -eq 0 -or $_.state -in $State) } |
        Sort-Object { [datetime]($_['updatedAt'] ?? $_['createdAt']) } -Descending | Select-Object -First 1
}

function Select-Relevant {
    # Without the failures of a commit older than one that's live: Test-DeploymentOrder.ps1 stopped those before they
    # changed anything, when somebody ran an old job again.
    param([object[]] $Items, [object] $Live)
    return $Items | Where-Object { $_ -and -not ($Live -and $_.state -in 'failure', 'error' -and (Find-SoarNewerDeployment -Root $Root -Commit $_.sha -Deployments @($Live))) }
}

function Get-Decision {
    # Returns the action and the reason for it.
    param([string] $Name, [string] $Environment, [object[]] $Full, [object[]] $Content, [bool] $Always)

    if (Get-Newest -Items $Full -State $inFlight) { return 'wait', 'A deployment is running or waiting for approval.' }
    $newer = Find-SoarNewerDeployment -Root $Root -Commit $head -Deployments (@($Full) + @($Content))
    if ($newer) { return 'none', "This run is from commit $($head.Substring(0, 7)), older than $($newer.sha.Substring(0, 7)), which was already deployed or tried." }
    if ($Always) { return 'deploy', 'Asked for by hand.' }

    $wanted = Get-WantedState -Commit 'HEAD' -Name $Name -Environment $Environment
    # GitHub marks older successes inactive when a newer one succeeds.
    $live = Get-Newest -Items $Full -State @('success')
    $newest = Get-Newest -Items (Select-Relevant -Items $Full -Live $live) -State @()
    if ($newest -and $newest.state -in 'failure', 'error') {
        if ((Test-Commit $newest.sha) -and (Get-WantedState -Commit $newest.sha -Name $Name -Environment $Environment).Deployment -ceq $wanted.Deployment) {
            return 'failed', "The last deployment failed and nothing has changed since ($($newest.sha.Substring(0, 7))). Fix it, or run the workflow with force."
        }
        # It writes the app settings long before it's done. Taking the change back in Git makes Git match the last success
        # again, and says nothing about what the failed one left behind.
        return 'deploy', "The last deployment ($($newest.sha.Substring(0, 7))) failed and may have stopped partway, so what is live isn't known."
    }

    if (-not $live) { return 'deploy', 'Nothing has been deployed here yet.' }
    if (-not (Test-Commit $live.sha)) { return 'deploy', 'The commit that was last deployed is no longer in the history.' }
    $deployed = Get-WantedState -Commit $live.sha -Name $Name -Environment $Environment
    if ($deployed.Deployment -cne $wanted.Deployment) { return 'deploy', "The release or settings changed since $($live.sha.Substring(0, 7))." }

    # A full deployment publishes playbooks too, so the later of the two is what's live.
    $published = Get-Newest -Items (@($live) + @($Content)) -State @('success')
    $contentSha = (Test-Commit $published.sha) ? $published.sha : $live.sha
    $same = (Get-WantedState -Commit $contentSha -Name $Name -Environment $Environment).Playbooks -ceq $wanted.Playbooks
    $newestContent = Get-Newest -Items (Select-Relevant -Items (@($live) + @($Content)) -Live $published) -State @()
    $failed = $newestContent -and $newestContent.state -in 'failure', 'error'
    if ($same -and -not $failed) { return 'none', 'What is live matches Git.' }
    if (Get-Newest -Items $Content -State $inFlight) { return 'wait', 'Playbooks are being published.' }
    if ($failed) {
        if ((Test-Commit $newestContent.sha) -and (Get-WantedState -Commit $newestContent.sha -Name $Name -Environment $Environment).Playbooks -ceq $wanted.Playbooks) {
            return 'failed', "The last playbook publish failed and nothing has changed since ($($newestContent.sha.Substring(0, 7))). Fix it, or run the workflow with force."
        }
        return 'playbooks', "The last playbook publish ($($newestContent.sha.Substring(0, 7))) failed, so what is live isn't known."
    }
    return 'playbooks', "Playbooks changed since $($contentSha.Substring(0, 7))."
}

$head = & git -C $Root rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw "$Root isn't a Git checkout." }
$files = @(Get-ChildItem -Path (Join-Path $Root 'clients') -Filter 'release.json' -Recurse -Depth 1 | Where-Object { $_.Directory.Name -ne '_template' } | Sort-Object FullName)
foreach ($file in $files) {
    $name = $file.Directory.Name
    if ($Client -and $name -ne $Client) { continue }
    $release = Read-SoarJson -Path $file.FullName

    foreach ($environment in $release.environments.Keys) {
        $version = $release.environments[$environment].version
        if (-not $version) { continue }

        $full = @($deployments["$name-$environment"])
        $content = @($deployments["$name-$environment-playbooks"])
        $action, $reason = Get-Decision -Name $name -Environment $environment -Full $full -Content $content -Always $Force
        [pscustomobject]@{ Client = $name; Environment = $environment; Version = $version; Action = $action; Reason = $reason }
    }
}
