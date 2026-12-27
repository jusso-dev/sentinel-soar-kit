// Azure role assignments on the SOAR resource group's resources (DESIGN.md 8, 10.9). Workspace-scoped
// assignments are in rbacWorkspace.bicep; Monitoring Metrics Publisher on the audit DCR is in auditTable.bicep.
//
// Graph and WindowsDefenderATP app roles, and the Responder.Invoke app role for the Logic App identity on the
// responder app registration, are Entra grants. A client admin runs scripts/Grant-AppRoles.ps1 through PIM for
// those; the pipeline never grants them (10.9).

@description('id-soar-responder principal ID.')
@minLength(36)
@maxLength(36)
param responderPrincipalId string

@description('Logic App system-assigned identity principal ID.')
@minLength(36)
@maxLength(36)
param logicAppPrincipalId string

@minLength(3)
@maxLength(24)
param funcStorageName string

@description('Container that holds the JSON playbook bundle.')
@minLength(3)
@maxLength(63)
param contentContainerName string

@minLength(3)
@maxLength(24)
param keyVaultName string

@minLength(1)
param appInsightsName string

@description('Deploy identity (gh-deploy-<client>) object ID. Empty skips its Key Vault grant.')
param deployPrincipalObjectId string = ''

@description('GUID of the "SOAR Key Vault Secret Writer" custom role from infra/onboarding/secretWriterRole.bicep. Empty skips the assignment (the deploy pipeline then can\'t store the callback URLs).')
param deployVaultWriterRoleId string = ''

@description('Object ID of the "Azure Security Insights" service principal in the client tenant (app ID 98785600-1bb7-4fb9-b9fa-19afe2c8a360). Empty skips the grant; a client admin then grants it once with "Manage playbook permissions".')
param sentinelAutomationPrincipalObjectId string = ''

var roles = {
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  storageBlobDataContributor: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  storageTableDataContributor: '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
  keyVaultSecretsUser: '4633458b-17de-408a-b874-0445c86b69e6'
  monitoringMetricsPublisher: '3913510d-42f4-4e42-8a64-420c390055eb'
  sentinelAutomationContributor: 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'
}

resource funcStorage 'Microsoft.Storage/storageAccounts@2024-01-01' existing = {
  name: funcStorageName
}

resource vault 'Microsoft.KeyVault/vaults@2024-11-01' existing = {
  name: keyVaultName
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' existing = {
  name: appInsightsName
}

// Function host (identity-based AzureWebJobsStorage, Durable Functions on blob, queue and table), the Flex
// deployment container, and the idempotency table. Blob Data Owner is what Microsoft documents for
// identity-based host storage.
var funcStorageRoles = [
  roles.storageBlobDataOwner
  roles.storageQueueDataContributor
  roles.storageTableDataContributor
]

resource responderStorage 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for role in funcStorageRoles: {
  name: guid(funcStorage.id, responderPrincipalId, role)
  scope: funcStorage
  properties: {
    principalId: responderPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role)
  }
}]

resource responderSecrets 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, responderPrincipalId, roles.keyVaultSecretsUser)
  scope: vault
  properties: {
    principalId: responderPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsUser)
    description: 'Key Vault references in the Function app settings (DESIGN.md 8).'
  }
}

// Entra-authenticated telemetry (App Insights local auth is off).
resource responderTelemetry 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(appInsights.id, responderPrincipalId, roles.monitoringMetricsPublisher)
  scope: appInsights
  properties: {
    principalId: responderPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
  }
}

resource logicTelemetry 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(appInsights.id, logicAppPrincipalId, roles.monitoringMetricsPublisher)
  scope: appInsights
  properties: {
    principalId: logicAppPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
  }
}

// The deploy identity writes the two workflow trigger URLs after zip deploy. It gets a custom set-only role on the
// SOAR vault, so it still can't read secrets (DESIGN.md 10.9).
resource deploySecrets 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(deployPrincipalObjectId) && !empty(deployVaultWriterRoleId)) {
  name: guid(vault.id, deployPrincipalObjectId, deployVaultWriterRoleId)
  scope: vault
  properties: {
    principalId: deployPrincipalObjectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', deployVaultWriterRoleId)
    description: 'Deploy pipeline sets approval-workflow-url and post-card-workflow-url. Set only, no read.'
  }
}

resource contentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' existing = {
  name: '${funcStorageName}/default/${contentContainerName}'
}

// The deploy identity publishes JSON playbooks (sync-playbooks.yml). Scoped to the one container, not the account:
// Durable state, idempotency records and the Function package live next to it.
resource deployContent 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(deployPrincipalObjectId)) {
  name: guid(contentContainer.id, deployPrincipalObjectId, roles.storageBlobDataContributor)
  scope: contentContainer
  properties: {
    principalId: deployPrincipalObjectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageBlobDataContributor)
    description: 'GitOps publishes the JSON playbook bundle (docs/gitops.md).'
  }
}

// Lets automation rules run the playbooks in this resource group (DESIGN.md 8).
resource sentinelRunsPlaybooks 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(sentinelAutomationPrincipalObjectId)) {
  name: guid(resourceGroup().id, sentinelAutomationPrincipalObjectId, roles.sentinelAutomationContributor)
  properties: {
    principalId: sentinelAutomationPrincipalObjectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelAutomationContributor)
    description: 'Microsoft Sentinel runs the SOAR playbooks (DESIGN.md 8).'
  }
}
