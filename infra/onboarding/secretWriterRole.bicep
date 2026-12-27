// One-off, per client, run by a client admin at onboarding (needs Microsoft.Authorization/roleDefinitions/write,
// for example Owner or User Access Administrator on the subscription, through PIM).
//
// Creates "SOAR Key Vault Secret Writer": can set secrets but not read them. The deploy pipeline uses it to write
// the two Logic App callback URLs to the SOAR vault, so the deploy identity still can't read Key Vault secrets
// (DESIGN.md 10.9). Put the output roleDefinitionId in soar.config.json as deployment.deployVaultWriterRoleId.
//
//   az deployment sub create -l <region> -f infra/onboarding/secretWriterRole.bicep -p soarResourceGroupName=rg-soar-prod

targetScope = 'subscription'

@description('The SOAR resource group. The role can only be assigned inside it.')
@minLength(1)
@maxLength(90)
param soarResourceGroupName string

var roleName = 'SOAR Key Vault Secret Writer (${soarResourceGroupName})'

resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, soarResourceGroupName, 'soar-kv-secret-writer')
  properties: {
    roleName: roleName
    description: 'Set Key Vault secrets without reading them. Used by the SOAR deploy pipeline for the workflow callback URLs.'
    type: 'CustomRole'
    assignableScopes: [
      '${subscription().id}/resourceGroups/${soarResourceGroupName}'
    ]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: [
          'Microsoft.KeyVault/vaults/secrets/setSecret/action'
        ]
        notDataActions: []
      }
    ]
  }
}

output roleDefinitionId string = role.name
