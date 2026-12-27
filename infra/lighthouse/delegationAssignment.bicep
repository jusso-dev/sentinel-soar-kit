// Assigns the Lighthouse registration definition to the SOAR resource group (called by delegation.bicep).

@minLength(1)
param registrationDefinitionId string

resource assignment 'Microsoft.ManagedServices/registrationAssignments@2022-10-01' = {
  name: guid(registrationDefinitionId, resourceGroup().id)
  properties: {
    registrationDefinitionId: registrationDefinitionId
  }
}

output id string = assignment.id
