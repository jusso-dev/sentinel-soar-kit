// CanNotDelete locks on the SOAR resource group and the VNet (DESIGN.md 10.8). The deploy pipeline never
// removes locks; deleting resources is a manual, PIM-gated job.

@maxLength(64)
param vnetName string = ''

resource groupLock 'Microsoft.Authorization/locks@2020-05-01' = {
  name: 'soar-rg-cannot-delete'
  properties: {
    level: 'CanNotDelete'
    notes: 'Sentinel SOAR kit. Deleting resources is a manual, PIM-gated job (DESIGN.md 10.8).'
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' existing = if (!empty(vnetName)) {
  name: empty(vnetName) ? 'none' : vnetName
}

resource vnetLock 'Microsoft.Authorization/locks@2020-05-01' = if (!empty(vnetName)) {
  name: 'soar-vnet-cannot-delete'
  scope: vnet
  properties: {
    level: 'CanNotDelete'
    notes: 'Sentinel SOAR kit network (DESIGN.md 10.8).'
  }
}
