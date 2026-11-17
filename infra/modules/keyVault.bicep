// Key Vault (DESIGN.md 9.1, 10.6): RBAC mode, soft delete and purge protection on, public access off.
//
// Holds the two Logic App request-trigger URLs. They carry a SAS signature and only exist after the
// workflows are zip deployed, so this module creates placeholders and the deploy pipeline overwrites them
// with listCallbackUrl results. Every Bicep run resets them to the placeholder, so the pipeline must always
// refresh them after the Logic App deploy and then restart the Function app (Key Vault references are
// otherwise cached for up to 24 hours).

param location string
param name string

@description('False only for tier none (test and demo).')
param isPrivate bool

param tags object = {}

@description('Value the workflow URL secrets hold until the deploy pipeline fills them. An .invalid host can never resolve.')
param placeholderUrl string = 'https://workflow-url-pending.invalid/'

resource vault 'Microsoft.KeyVault/vaults@2024-11-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
    publicNetworkAccess: isPrivate ? 'Disabled' : 'Enabled'
    networkAcls: isPrivate
      ? { defaultAction: 'Deny', bypass: 'None', ipRules: [], virtualNetworkRules: [] }
      : { defaultAction: 'Allow', bypass: 'AzureServices' }
  }
}

resource approvalUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: vault
  name: 'approval-workflow-url'
  properties: {
    value: placeholderUrl
    contentType: 'text/uri-list; Logic App approval workflow trigger URL (SAS). Set by the deploy pipeline.'
  }
}

resource postCardUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: vault
  name: 'post-card-workflow-url'
  properties: {
    value: placeholderUrl
    contentType: 'text/uri-list; Logic App post-card workflow trigger URL (SAS). Set by the deploy pipeline.'
  }
}

output id string = vault.id
output name string = vault.name
output uri string = vault.properties.vaultUri
output approvalSecretUri string = '${vault.properties.vaultUri}secrets/${approvalUrl.name}/'
output postCardSecretUri string = '${vault.properties.vaultUri}secrets/${postCardUrl.name}/'
