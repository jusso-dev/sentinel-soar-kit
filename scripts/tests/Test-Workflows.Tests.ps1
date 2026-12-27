BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'Test-Workflows.ps1'

    # Copies the repo's infra/workflows into a fresh TestDrive root and returns that root.
    function Copy-WorkflowRoot {
        $root = Join-Path $TestDrive "repo-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'infra')
        Copy-Item -Path (Join-Path $script:RepoRoot 'infra/workflows') -Destination (Join-Path $root 'infra/workflows') -Recurse
        return $root
    }

    function Edit-Workflow {
        param([string] $Root, [string] $Name, [scriptblock] $Change)
        $path = Join-Path $Root "infra/workflows/$Name/workflow.json"
        $doc = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -Depth 100
        & $Change $doc
        $doc | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $path
    }
}

Describe 'Test-Workflows' {
    BeforeEach {
        Mock Write-Host {}
    }

    It 'passes on the repo''s own workflows' {
        $null = & $script:Script
        $LASTEXITCODE | Should -Be 0
    }

    It 'fails on a file that isn''t valid JSON' {
        $root = Copy-WorkflowRoot
        Set-Content -LiteralPath (Join-Path $root 'infra/workflows/parameters.json') -Value '{ "a": '
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails when a workflow has no triggers' {
        $root = Copy-WorkflowRoot
        Edit-Workflow -Root $root -Name 'post-card' -Change { param($d) $d.definition.triggers = @{} }
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails when a workflow uses a connection connections.json doesn''t define' {
        $root = Copy-WorkflowRoot
        Edit-Workflow -Root $root -Name 'post-card' -Change { param($d) $d.definition.actions.Post_card_in_a_chat_or_channel.inputs.host.connection.referenceName = 'teams2' }
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails when a trigger workflow drifts from notify' {
        $root = Copy-WorkflowRoot
        Edit-Workflow -Root $root -Name 'respond-user' -Change { param($d) $d.definition.actions.Call_responder.operationOptions = '' }
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'passes when trigger workflows differ only in their playbook name' {
        $root = Copy-WorkflowRoot
        $src = Join-Path $root 'infra/workflows/notify/workflow.json'
        $dir = New-Item -ItemType Directory -Path (Join-Path $root 'infra/workflows/respond-extra')
        (Get-Content -LiteralPath $src -Raw).Replace('notify', 'respond-extra') | Set-Content -LiteralPath (Join-Path $dir 'workflow.json')
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 0
    }

    It 'fails when a workflow references a parameter parameters.json doesn''t define' {
        $root = Copy-WorkflowRoot
        Edit-Workflow -Root $root -Name 'post-card' -Change { param($d) $d.definition.actions.Post_card_in_a_chat_or_channel.inputs.body.recipient.groupId = "@parameters('missingParam')" }
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails when a sensitive action or trigger lacks secureData for inputs and outputs' {
        $root = Copy-WorkflowRoot
        Edit-Workflow -Root $root -Name 'approval' -Change { param($d) $d.definition.actions.Send_decision_to_responder.Remove('runtimeConfiguration') }
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }

    It 'fails when notify/workflow.json is missing' {
        $root = Copy-WorkflowRoot
        Remove-Item -LiteralPath (Join-Path $root 'infra/workflows/notify') -Recurse
        $null = & $script:Script -Root $root
        $LASTEXITCODE | Should -Be 1
    }
}
