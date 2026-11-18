BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'New-SoarPlaybook.ps1'
    $script:Validate = Join-Path $script:ScriptsRoot 'Test-Workflows.ps1'

    function Copy-WorkflowRoot {
        $root = Join-Path $TestDrive "repo-$([guid]::NewGuid())"
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'infra')
        Copy-Item -Path (Join-Path $script:RepoRoot 'infra/workflows') -Destination (Join-Path $root 'infra/workflows') -Recurse
        return $root
    }
}

Describe 'New-SoarPlaybook' {
    BeforeEach {
        Mock Write-Host {}
    }

    It 'creates a workflow that passes Test-Workflows' {
        $root = Copy-WorkflowRoot
        & $script:Script -Name 'respond-mfa-fatigue' -QuickWin 'mfaFatigue' -Root $root
        $path = Join-Path $root 'infra/workflows/respond-mfa-fatigue/workflow.json'
        $path | Should -Exist
        (Get-Content -LiteralPath $path -Raw) | Should -Match '/api/incidents/respond-mfa-fatigue"'
        $null = & $script:Validate -Root $root
        $LASTEXITCODE | Should -Be 0
    }

    It 'prints the PascalCase constant without spaces' {
        $root = Copy-WorkflowRoot
        & $script:Script -Name 'respond-mfa-fatigue' -Root $root
        Should -Invoke Write-Host -ParameterFilter { "$Object" -match 'const RespondMfaFatigue = "respond-mfa-fatigue"' }
    }

    It 'refuses a playbook that already exists' {
        $root = Copy-WorkflowRoot
        { & $script:Script -Name 'respond-user' -Root $root } | Should -Throw '*already exists*'
    }

    It 'refuses a name that does not start with respond-' {
        { & $script:Script -Name 'mfa-fatigue' -Root (Copy-WorkflowRoot) } | Should -Throw
    }

    It 'writes nothing with -WhatIf' {
        $root = Copy-WorkflowRoot
        & $script:Script -Name 'respond-mfa-fatigue' -Root $root -WhatIf
        Join-Path $root 'infra/workflows/respond-mfa-fatigue' | Should -Not -Exist
    }
}
