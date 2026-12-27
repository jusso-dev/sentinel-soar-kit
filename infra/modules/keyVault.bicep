// Key Vault (DESIGN.md 9.1, 10.6): RBAC mode, soft delete and purge protection on, public access off.
//
// Holds the two Logic App request-trigger URLs. They carry a SAS signature and only exist after the
// workflows are zip deployed, so on a new environment this module creates placeholders and the deploy
// pipeline overwrites them with listCallbackUrl results. Writing a secret here resets it to the placeholder,
// so the pipeline sets seedWorkflowUrlSecrets=false once the workflows exist, and after writing the real URLs
// refreshes the Function app's Key Vault references and restarts it (references are otherwise cached for up
// to 24 hours).

@minLength(1)
param location string

@minLength(3)
@maxLength(24)
param name string

@description('False only for tier none (test and demo).')
param isPrivate bool

param tags object = {}

@description('Value the workflow URL secrets hold until the deploy pipeline fills them. An .invalid host can never resolve.')
param placeholderUrl string = 'https://workflow-url-pending.invalid/'

@description('Write the placeholder workflow URL secrets. False keeps the real URLs the pipeline stored earlier.')
param seedWorkflowUrlSecrets bool = false

var approvalSecretName = 'approval-workflow-url'
var postCardSecretName = 'post-card-workflow-url'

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

resource approvalUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = if (seedWorkflowUrlSecrets) {
  parent: vault
  name: approvalSecretName
  properties: {
    value: placeholderUrl
    contentType: 'text/uri-list; Logic App approval workflow trigger URL (SAS). Set by the deploy pipeline.'
  }
}

resource postCardUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = if (seedWorkflowUrlSecrets) {
  parent: vault
  name: postCardSecretName
  properties: {
    value: placeholderUrl
    contentType: 'text/uri-list; Logic App post-card workflow trigger URL (SAS). Set by the deploy pipeline.'
  }
}

output id string = vault.id
output name string = vault.name
output uri string = vault.properties.vaultUri
// Versionless URIs built from names, so they hold whether or not the secrets were written on this run.
output approvalSecretUri string = '${vault.properties.vaultUri}secrets/${approvalSecretName}/'
output postCardSecretUri string = '${vault.properties.vaultUri}secrets/${postCardSecretName}/'
