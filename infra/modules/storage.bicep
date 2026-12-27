// Storage accounts (DESIGN.md 9.1, 10.6).
//
// Two accounts:
//   func  : Function host, Durable state, Flex deployment package and the idempotency table. Shared key
//           access off, identity-based connections only.
//   logic : Logic App Standard host storage. Shared key access must stay ON: Microsoft documents that
//           storage account key access can't be disabled for Standard logic apps on the Workflow Service
//           Plan, because the Azure Files content share has no identity-based option there
//           (learn.microsoft.com/azure/logic-apps/create-single-tenant-workflows-azure-portal). Blob, queue
//           and table use the logic host identity; only the content share uses the key. The policy module
//           exempts this account from the shared-key deny.
// Both: public network access off (private tiers), TLS 1.2, no anonymous blob access, soft delete on.

@minLength(1)
param location string

@minLength(3)
@maxLength(24)
param funcStorageName string

@minLength(3)
@maxLength(24)
param logicStorageName string

@description('False only for tier none (test and demo): accounts stay reachable publicly, still without anonymous access.')
param isPrivate bool

@description('Blob container for the Flex Consumption deployment package.')
@minLength(3)
@maxLength(63)
param deploymentContainerName string = 'app-package'

@description('Blob container for JSON playbooks (Soar:Clients:PlaybookBundleUrl). GitOps writes one file here; the responder reads it.')
@minLength(3)
@maxLength(63)
param contentContainerName string = 'soar-content'

@description('Idempotency table (Soar:Clients:IdempotencyTableName).')
@minLength(3)
@maxLength(63)
param idempotencyTableName string = 'SoarIdempotency'

@description('Azure Files share for the Logic App content (WEBSITE_CONTENTSHARE).')
@minLength(3)
@maxLength(63)
param logicContentShareName string

param tags object = {}

var networkAcls = isPrivate
  ? { defaultAction: 'Deny', bypass: 'None', ipRules: [], virtualNetworkRules: [] }
  : { defaultAction: 'Allow', bypass: 'AzureServices' }

var common = {
  minimumTlsVersion: 'TLS1_2'
  supportsHttpsTrafficOnly: true
  allowBlobPublicAccess: false
  allowCrossTenantReplication: false
  defaultToOAuthAuthentication: true
  publicNetworkAccess: isPrivate ? 'Disabled' : 'Enabled'
  networkAcls: networkAcls
  encryption: {
    keySource: 'Microsoft.Storage'
    requireInfrastructureEncryption: true
    services: {
      blob: { enabled: true, keyType: 'Account' }
      file: { enabled: true, keyType: 'Account' }
      queue: { enabled: true, keyType: 'Account' }
      table: { enabled: true, keyType: 'Account' }
    }
  }
}

resource func 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: funcStorageName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: union(common, { allowSharedKeyAccess: false })
}

resource funcBlob 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: func
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: true, days: 7 }
    containerDeleteRetentionPolicy: { enabled: true, days: 7 }
  }
}

resource deploymentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: funcBlob
  name: deploymentContainerName
  properties: { publicAccess: 'None' }
}

resource contentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: funcBlob
  name: contentContainerName
  properties: { publicAccess: 'None' }
}

resource funcTables 'Microsoft.Storage/storageAccounts/tableServices@2024-01-01' = {
  parent: func
  name: 'default'
}

resource idempotencyTable 'Microsoft.Storage/storageAccounts/tableServices/tables@2024-01-01' = {
  parent: funcTables
  name: idempotencyTableName
}

resource logic 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: logicStorageName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: union(common, { allowSharedKeyAccess: true })
}

resource logicBlob 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: logic
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: true, days: 7 }
    containerDeleteRetentionPolicy: { enabled: true, days: 7 }
  }
}

resource logicFiles 'Microsoft.Storage/storageAccounts/fileServices@2024-01-01' = {
  parent: logic
  name: 'default'
  properties: {
    shareDeleteRetentionPolicy: { enabled: true, days: 7 }
  }
}

// Created here because, with public access off, the platform can't create it on first start.
resource logicShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2024-01-01' = {
  parent: logicFiles
  name: logicContentShareName
  properties: { shareQuota: 100 }
}

output funcId string = func.id
output funcName string = func.name
output funcBlobEndpoint string = func.properties.primaryEndpoints.blob
output funcTableEndpoint string = func.properties.primaryEndpoints.table
output deploymentContainerUrl string = '${func.properties.primaryEndpoints.blob}${deploymentContainerName}'
output contentContainerName string = contentContainer.name
output contentContainerUrl string = '${func.properties.primaryEndpoints.blob}${contentContainerName}'
output logicId string = logic.id
output logicName string = logic.name
output logicBlobEndpoint string = logic.properties.primaryEndpoints.blob
output logicQueueEndpoint string = logic.properties.primaryEndpoints.queue
output logicTableEndpoint string = logic.properties.primaryEndpoints.table
output logicContentShareName string = logicShare.name
