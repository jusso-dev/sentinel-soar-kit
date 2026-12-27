// Diagnostic settings to the client's Sentinel workspace (DESIGN.md 10.8): Function app, Logic App (workflow
// runtime), Key Vault (audit), storage (read, write, delete), NSGs and Azure Firewall (strict).
//
// Not here:
//   - VNet flow logs: they need a Network Watcher in the region (usually in NetworkWatcherRG, outside the SOAR
//     resource group) and a storage account; Traffic Analytics then sends them to the workspace. A client admin
//     enables them once (onboarding checklist).
//   - The subscription activity log: a subscription-scope deployment. Most clients already stream it to
//     Sentinel through the Azure Activity connector; the onboarding checklist confirms it.

@minLength(1)
param sentinelWorkspaceResourceId string
@minLength(2)
@maxLength(60)
param functionAppName string
@minLength(2)
@maxLength(60)
param logicAppName string
@minLength(3)
@maxLength(24)
param keyVaultName string
@minLength(1)
param storageAccountNames string[]
param nsgNames string[]

@description('Azure Firewall name. Empty when the tier isn\'t strict.')
param firewallName string = ''

var settingName = 'soar-to-sentinel'

resource functionApp 'Microsoft.Web/sites@2024-11-01' existing = {
  name: functionAppName
}

resource logicApp 'Microsoft.Web/sites@2024-11-01' existing = {
  name: logicAppName
}

resource vault 'Microsoft.KeyVault/vaults@2024-11-01' existing = {
  name: keyVaultName
}

resource accounts 'Microsoft.Storage/storageAccounts@2024-01-01' existing = [for name in storageAccountNames: {
  name: name
}]

resource blobServices 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' existing = [for (name, i) in storageAccountNames: {
  parent: accounts[i]
  name: 'default'
}]

resource queueServices 'Microsoft.Storage/storageAccounts/queueServices@2024-01-01' existing = [for (name, i) in storageAccountNames: {
  parent: accounts[i]
  name: 'default'
}]

resource tableServices 'Microsoft.Storage/storageAccounts/tableServices@2024-01-01' existing = [for (name, i) in storageAccountNames: {
  parent: accounts[i]
  name: 'default'
}]

resource fileServices 'Microsoft.Storage/storageAccounts/fileServices@2024-01-01' existing = [for (name, i) in storageAccountNames: {
  parent: accounts[i]
  name: 'default'
}]

resource nsgs 'Microsoft.Network/networkSecurityGroups@2024-05-01' existing = [for name in nsgNames: {
  name: name
}]

resource firewall 'Microsoft.Network/azureFirewalls@2024-05-01' existing = if (!empty(firewallName)) {
  name: empty(firewallName) ? 'none' : firewallName
}

var allLogs = [ { categoryGroup: 'allLogs', enabled: true } ]
var auditLogs = [ { categoryGroup: 'audit', enabled: true } ]
var allMetrics = [ { category: 'AllMetrics', enabled: true } ]

// FunctionAppLogs feeds the "zero invocations" alert in monitoringAlerts.bicep.
resource functionDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: settingName
  scope: functionApp
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
    metrics: allMetrics
  }
}

resource logicDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: settingName
  scope: logicApp
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
    metrics: allMetrics
  }
}

resource vaultDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: settingName
  scope: vault
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: auditLogs
    metrics: allMetrics
  }
}

// Storage logs (read, write, delete) are per service.
resource blobDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (name, i) in storageAccountNames: {
  name: settingName
  scope: blobServices[i]
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
  }
}]

resource queueDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (name, i) in storageAccountNames: {
  name: settingName
  scope: queueServices[i]
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
  }
}]

resource tableDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (name, i) in storageAccountNames: {
  name: settingName
  scope: tableServices[i]
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
  }
}]

resource fileDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (name, i) in storageAccountNames: {
  name: settingName
  scope: fileServices[i]
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
  }
}]

resource nsgDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (name, i) in nsgNames: {
  name: settingName
  scope: nsgs[i]
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logs: allLogs
  }
}]

resource firewallDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(firewallName)) {
  name: settingName
  scope: firewall
  properties: {
    workspaceId: sentinelWorkspaceResourceId
    logAnalyticsDestinationType: 'Dedicated'
    logs: allLogs
    metrics: allMetrics
  }
}
