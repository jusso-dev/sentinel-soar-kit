// Standard tier egress (DESIGN.md 10.5): fixed outbound IP for the integration and runner subnets.

@minLength(1)
param location string

@minLength(1)
@maxLength(76)
param name string
param tags object = {}

resource pip 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${name}'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Regional' }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource nat 'Microsoft.Network/natGateways@2024-05-01' = {
  name: name
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    idleTimeoutInMinutes: 4
    publicIpAddresses: [ { id: pip.id } ]
  }
}

output id string = nat.id
output publicIp string = pip.properties.ipAddress
