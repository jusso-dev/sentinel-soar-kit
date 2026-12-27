// User-assigned managed identity for the responder (DESIGN.md 8). Graph and WindowsDefenderATP app roles
// are granted by a client admin with scripts/Grant-AppRoles.ps1 (DESIGN.md 10.9), not here.

@description('Azure region.')
@minLength(1)
param location string

@description('Name of the responder identity.')
@minLength(3)
@maxLength(128)
param name string

param tags object = {}

resource responder 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: name
  location: location
  tags: tags
}

output id string = responder.id
output name string = responder.name
output principalId string = responder.properties.principalId
output clientId string = responder.properties.clientId
