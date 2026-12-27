// Azure Policy on the SOAR resource group (DESIGN.md 10.8), built-in definitions only, Deny where the
// definition allows it. GUIDs checked against Azure/azure-policy built-in-policies/policyDefinitions (Nov 2026).
//
// Controls with no Deny-capable built-in, and what this module does instead:
//   - Function app TLS, FTP/FTPS-only, FTP and SCM basic auth: built-ins are AuditIfNotExists only. Assigned as
//     audit. functionApp.bicep sets them; Flex Consumption has no FTP at all.
//   - Logic App Standard (kind functionapp,workflowapp): every Function-app and App-Service built-in for HTTPS,
//     TLS, FTP and basic auth excludes it. Only "App Service apps should disable public network access"
//     reaches it, and the Logic App is exempt from that by design (10.8: public endpoint restricted to the
//     AzureSentinel tag). A custom policy would be needed; out of scope for built-ins.
//   - "Allowed locations for resource groups" evaluates the resource group itself, so it does nothing at RG
//     scope. Only "Allowed locations" is assigned.
//   - Diagnostic settings (deployIfNotExists): diagnostics.bicep deploys them directly, so a DINE policy
//     would only duplicate them and need a managed identity with write rights. Not assigned.
//
// Exemptions, scoped to single resources:
//   - Logic App: "App Service apps should disable public network access".
//   - Logic App host storage: "Storage accounts should prevent shared key access" (Workflow Service Plan
//     can't run without it, see storage.bicep).
//   - tier none: no public-access assignments at all (test and demo only).

@minLength(1)
param location string

@description('Resource IDs to exempt from the public-network-access and shared-key denies.')
@minLength(1)
param logicAppId string
@minLength(1)
param logicStorageId string

@description('False for tier none: skip the public-access denies.')
param isPrivate bool

@description('Assign Deny effects. False switches every assignment to Audit (useful for a first dry deployment).')
param enforce bool = true

@minLength(1)
param namePrefix string

var deny = enforce ? 'Deny' : 'Audit'
var audit = 'AuditIfNotExists'

func def(id string) string => tenantResourceId('Microsoft.Authorization/policyDefinitions', id)

var definitions = {
  functionPublicAccess: '969ac98b-88a8-449f-883c-2e9adb123127'
  appServicePublicAccess: '1b5ef780-c53c-4a64-87f3-bb9c8c8094ba'
  functionHttpsOnly: '6d555dd1-86f2-4f1c-8ed7-5abae7c6cbab'
  functionLatestTls: 'f9d614c5-c173-4d56-95a7-b4437057d193'
  functionFtpsOnly: '399b2637-a50f-4f95-96f8-3a145476eb15'
  functionFtpLocalAuth: '3357bf2d-1d96-4829-9724-998ef6e7b1d2'
  functionScmLocalAuth: '5826c6cd-9302-4aee-bced-3b1698a08f29'
  storagePublicAccess: 'b2982f36-99f2-4db5-8eff-283140c09693'
  storageSharedKey: '8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54'
  storageBlobPublic: '4fa4b6c0-31ca-4c0d-b10d-24b96f62a751'
  storageMinTls: 'fe83a0eb-a853-422d-aac2-1bffd182c5d0'
  keyVaultPublicAccess: '405c5871-3e91-4644-8a63-58e19d68ff5b'
  keyVaultRbac: '12d4fa5e-1f9f-4c21-97a9-b99b3c6611b5'
  keyVaultDeletionProtection: '0b60c0b2-2dc2-4e1c-b5c9-abbed971de53'
  allowedLocations: 'e56962a6-4747-49cd-b67b-bf8b01975c4c'
  appInsightsEntraOnly: '199d5677-e4d9-4264-9465-efe1839c06bd'
  appInsightsNoPublic: '1bc02227-0cb6-4e11-8f53-eb0b22eab7e8'
  workspaceEntraOnly: 'e15effd4-2278-4c65-a0da-4d6f6d1890e2'
  workspaceNoPublic: '6c53d030-cc64-46f0-906d-2bc061cd1334'
}

var always = [
  { key: 'func-https', id: definitions.functionHttpsOnly, effect: deny, params: {} }
  { key: 'func-tls', id: definitions.functionLatestTls, effect: audit, params: {} }
  { key: 'func-ftps', id: definitions.functionFtpsOnly, effect: audit, params: {} }
  { key: 'func-ftp-auth', id: definitions.functionFtpLocalAuth, effect: audit, params: {} }
  { key: 'func-scm-auth', id: definitions.functionScmLocalAuth, effect: audit, params: {} }
  { key: 'st-shared-key', id: definitions.storageSharedKey, effect: deny, params: {} }
  { key: 'st-blob-public', id: definitions.storageBlobPublic, effect: deny, params: {} }
  { key: 'st-min-tls', id: definitions.storageMinTls, effect: deny, params: { minimumTlsVersion: { value: 'TLS1_2' } } }
  { key: 'kv-rbac', id: definitions.keyVaultRbac, effect: deny, params: {} }
  { key: 'kv-deletion', id: definitions.keyVaultDeletionProtection, effect: deny, params: {} }
  { key: 'locations', id: definitions.allowedLocations, effect: deny, params: { listOfAllowedLocations: { value: [ location, 'global' ] } } }
  { key: 'ai-entra-only', id: definitions.appInsightsEntraOnly, effect: deny, params: {} }
  { key: 'law-entra-only', id: definitions.workspaceEntraOnly, effect: deny, params: {} }
]

var privateOnly = [
  { key: 'func-public', id: definitions.functionPublicAccess, effect: deny, params: {} }
  { key: 'app-public', id: definitions.appServicePublicAccess, effect: deny, params: {} }
  { key: 'st-public', id: definitions.storagePublicAccess, effect: deny, params: {} }
  { key: 'kv-public', id: definitions.keyVaultPublicAccess, effect: deny, params: {} }
  { key: 'ai-public', id: definitions.appInsightsNoPublic, effect: deny, params: {} }
  { key: 'law-public', id: definitions.workspaceNoPublic, effect: deny, params: {} }
]

var assignments = isPrivate ? concat(always, privateOnly) : always

resource assigned 'Microsoft.Authorization/policyAssignments@2024-04-01' = [for a in assignments: {
  name: take('${namePrefix}-${a.key}', 64)
  properties: {
    displayName: 'SOAR ${a.key}'
    description: 'Sentinel SOAR kit platform control (DESIGN.md 10.8).'
    policyDefinitionId: def(a.id)
    enforcementMode: 'Default'
    parameters: union({ effect: { value: a.effect } }, a.params)
  }
}]

// Exemptions name the assignment by ID, not assigned[indexOf(...)]: ARM evaluates a skipped resource's
// dependsOn, so for tier none (no 'app-public') the index was -1 and validation failed.
func assignmentId(namePrefix string, key string) string =>
  resourceId('Microsoft.Authorization/policyAssignments', take('${namePrefix}-${key}', 64))

resource logicAppPublicExemption 'Microsoft.Authorization/policyExemptions@2022-07-01-preview' = if (isPrivate) {
  name: take('${namePrefix}-logic-public-access', 64)
  scope: logicApp
  dependsOn: [ assigned ]
  properties: {
    policyAssignmentId: assignmentId(namePrefix, 'app-public')
    exemptionCategory: 'Mitigated'
    displayName: 'Logic App public endpoint (AzureSentinel tag only)'
    description: 'Sentinel calls the incident triggers from Microsoft\'s service, so the Logic App keeps a public endpoint restricted to the AzureSentinel service tag (DESIGN.md 10.3, 10.8).'
  }
}

resource logicStorageSharedKeyExemption 'Microsoft.Authorization/policyExemptions@2022-07-01-preview' = {
  name: take('${namePrefix}-logic-storage-shared-key', 64)
  scope: logicStorage
  dependsOn: [ assigned ]
  properties: {
    policyAssignmentId: assignmentId(namePrefix, 'st-shared-key')
    exemptionCategory: 'Waiver'
    displayName: 'Logic App host storage needs shared key'
    description: 'Logic App Standard on the Workflow Service Plan can\'t run with storage account key access disabled (Azure Files content share). Blob, queue and table use managed identity.'
  }
}

resource logicApp 'Microsoft.Web/sites@2024-11-01' existing = {
  name: last(split(logicAppId, '/'))
}

resource logicStorage 'Microsoft.Storage/storageAccounts@2024-01-01' existing = {
  name: last(split(logicStorageId, '/'))
}
