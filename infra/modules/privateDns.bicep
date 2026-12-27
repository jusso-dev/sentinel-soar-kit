// Private DNS zones and VNet links (DESIGN.md 10.6). Deployed into the SOAR resource group, or into the
// client's central DNS resource group when network.centralPrivateDnsResourceGroupId is set (onboarding
// question 14). In the central case the zones must already exist; this module only adds the VNet links.

@minLength(1)
param vnetId string

@description('Create the zones. False when linking to the client\'s existing central zones.')
param createZones bool = true

@minLength(1)
@maxLength(80)
param linkName string

param tags object = {}

var zoneNames = [
  'privatelink.azurewebsites.net'
  'privatelink.blob.${az.environment().suffixes.storage}'
  'privatelink.queue.${az.environment().suffixes.storage}'
  'privatelink.table.${az.environment().suffixes.storage}'
  'privatelink.file.${az.environment().suffixes.storage}'
  'privatelink.vaultcore.azure.net'
  'privatelink.monitor.azure.com'
  'privatelink.oms.opinsights.azure.com'
  'privatelink.ods.opinsights.azure.com'
  'privatelink.agentsvc.azure-automation.net'
]

resource zones 'Microsoft.Network/privateDnsZones@2024-06-01' = [for zone in zoneNames: if (createZones) {
  name: zone
  location: 'global'
  tags: tags
}]

resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = [for (zone, i) in zoneNames: {
  name: '${zone}/${linkName}'
  location: 'global'
  tags: tags
  dependsOn: [ zones[i] ]
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnetId }
  }
}]

var zoneIds = [for zone in zoneNames: resourceId('Microsoft.Network/privateDnsZones', zone)]

output sites string = zoneIds[0]
output blob string = zoneIds[1]
output queue string = zoneIds[2]
output table string = zoneIds[3]
output file string = zoneIds[4]
output vault string = zoneIds[5]
output monitor string = zoneIds[6]
output oms string = zoneIds[7]
output ods string = zoneIds[8]
output agentsvc string = zoneIds[9]
