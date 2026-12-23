[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Mock state must be global; see TestHelpers.ps1.')]
param()

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Script = Join-Path $script:ScriptsRoot 'Get-ClientApp.ps1'
}

Describe 'Get-ClientApp' {
    AfterAll { Remove-SoarTestGlobal }

    It 'tells the Function app and the Logic App apart (a Logic App is also a kind of function app)' {
        Mock Invoke-SoarAzCli { @(@{ name = 'func-soar-acme'; kind = 'functionapp,linux' }, @{ name = 'la-soar-acme'; kind = 'functionapp,workflowapp' }) }
        $app = & $script:Script -Client acme -Environment prod -ResourceGroup rg
        $app.FunctionApp | Should -Be 'func-soar-acme'
        $app.LogicApp | Should -Be 'la-soar-acme'
        Should -Invoke Invoke-SoarAzCli -ParameterFilter { "$Arguments" -like "*soar-client`" == 'acme'*soar-environment`" == 'prod'*" }
    }

    It 'fails when it finds <Count>' -ForEach @(@{ Count = 0 }, @{ Count = 2 }) {
        $global:SoarTestCount = $Count
        Mock Invoke-SoarAzCli { 1..2 | Select-Object -First $global:SoarTestCount | ForEach-Object { @{ name = "func$_"; kind = 'functionapp,linux' } } }
        { & $script:Script -Client acme -Environment prod -ResourceGroup rg } | Should -Throw '*Has it been deployed?*'
    }
}
