// Private endpoints with DNS zone groups (DESIGN.md 10.2, 10.6): Function app, Logic App, both storage
// accounts, Key Vault and AMPLS. Each entry: { name, resourceId, groupId, zoneIds: [ ... ] }.

@minLength(1)
param location string

@minLength(1)
param subnetId string

@description('Endpoints to create. Each item: name (string), resourceId (string), groupId (string), zoneIds (array of private DNS zone resource IDs).')
@minLength(1)
param endpoints array

param tags object = {}

resource pe 'Microsoft.Network/privateEndpoints@2024-05-01' = [for ep in endpoints: {
  name: 'pe-${ep.name}'
  location: location
  tags: tags
  properties: {
    subnet: { id: subnetId }
    customNetworkInterfaceName: 'nic-pe-${ep.name}'
    privateLinkServiceConnections: [
      {
        name: ep.name
        properties: {
          privateLinkServiceId: ep.resourceId
          groupIds: [ ep.groupId ]
        }
      }
    ]
  }
}]

resource zoneGroups 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = [for (ep, i) in endpoints: {
  parent: pe[i]
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [for zoneId in ep.zoneIds: {
      name: last(split(zoneId, '/'))
      properties: { privateDnsZoneId: zoneId }
    }]
  }
}]
