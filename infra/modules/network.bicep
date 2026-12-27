// VNet, subnets, NSGs and route tables (DESIGN.md 10.2, 10.5).
//
// Layout, carved from addressSpace with fixed indexes so it never changes between deployments:
//   snet-func-integration   /26  index 0 (delegated to Microsoft.App/environments, Flex Consumption)
//   snet-logic-integration  /26  index 1 (delegated to Microsoft.Web/serverFarms, Logic App Standard)
//   snet-private-endpoints  /27  first half of the third /26
//   snet-runner             /28  third quarter of the third /26
//   AzureFirewallSubnet     /26  index 4 (strict only)
//   AzureFirewallManagementSubnet /26 index 5 (strict only)
// standard fits in a /24. strict needs a /23, because Firewall Basic needs two extra /26 subnets and
// 10.2's sizes add up to more than 256 addresses.

@minLength(1)
param location string

@minLength(2)
@maxLength(58)
param vnetName string

@description('VNet address space. /24 or larger for standard, /23 or larger for strict.')
@minLength(1)
param addressSpace string

@allowed([ 'standard', 'strict' ])
param tier string

@description('NAT gateway resource ID (standard tier). Empty for strict.')
param natGatewayId string = ''

param tags object = {}

var isStrict = tier == 'strict'

var funcPrefix = cidrSubnet(addressSpace, 26, 0)
var logicPrefix = cidrSubnet(addressSpace, 26, 1)
var pePrefix = cidrSubnet(addressSpace, 27, 4)
var runnerPrefix = cidrSubnet(addressSpace, 28, 10)
// Only computed for strict: a /24 has no /26 at index 4 or 5, and ARM evaluates only the taken branch of if().
var firewallPrefix = isStrict ? cidrSubnet(addressSpace, 26, 4) : ''
var firewallMgmtPrefix = isStrict ? cidrSubnet(addressSpace, 26, 5) : ''

// Azure Firewall takes the first usable address in AzureFirewallSubnet (.4). cidrHost index 3 is that address.
var firewallPrivateIp = isStrict ? cidrHost(firewallPrefix, 3) : ''

var natRef = empty(natGatewayId) ? null : { id: natGatewayId }

// Outbound rules for the integration subnets (10.5 standard tier). Strict adds the firewall on top through
// the route table; these NSG rules still apply because NSGs evaluate the real destination.
var integrationOutbound = [
  {
    name: 'allow-vnet-https-smb'
    properties: {
      priority: 100
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'VirtualNetwork'
      destinationPortRanges: [ '443', '445' ]
    }
  }
  {
    name: 'allow-entra'
    properties: {
      priority: 110
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'AzureActiveDirectory'
      destinationPortRange: '443'
    }
  }
  {
    name: 'allow-arm'
    properties: {
      priority: 120
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'AzureResourceManager'
      destinationPortRange: '443'
    }
  }
  {
    name: 'allow-azure-monitor'
    properties: {
      priority: 130
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'AzureMonitor'
      destinationPortRange: '443'
    }
  }
  {
    // NSGs can't filter by FQDN. This is the honest limit of the standard tier (10.5): mainly the Defender
    // for Endpoint API, which no service tag is confirmed to cover.
    name: 'allow-internet-https'
    properties: {
      priority: 140
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'Internet'
      destinationPortRange: '443'
    }
  }
]

var denyAllOutbound = {
  name: 'deny-all-outbound'
  properties: {
    priority: 4000
    direction: 'Outbound'
    access: 'Deny'
    protocol: '*'
    sourceAddressPrefix: '*'
    sourcePortRange: '*'
    destinationAddressPrefix: '*'
    destinationPortRange: '*'
  }
}

var vnetOnlyInbound = [
  {
    name: 'allow-vnet-inbound'
    properties: {
      priority: 100
      direction: 'Inbound'
      access: 'Allow'
      protocol: '*'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'VirtualNetwork'
      destinationPortRange: '*'
    }
  }
  {
    name: 'deny-all-inbound'
    properties: {
      priority: 4000
      direction: 'Inbound'
      access: 'Deny'
      protocol: '*'
      sourceAddressPrefix: '*'
      sourcePortRange: '*'
      destinationAddressPrefix: '*'
      destinationPortRange: '*'
    }
  }
]

// Logic App Standard nodes talk to each other on 20000-30000 inside their subnet (10.3).
var logicNodeRule = {
  name: 'allow-logic-nodes'
  properties: {
    priority: 105
    direction: 'Outbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: logicPrefix
    sourcePortRange: '*'
    destinationAddressPrefix: logicPrefix
    destinationPortRange: '20000-30000'
  }
}

// The runner also needs plain HTTP for the Ubuntu package archive (cloud-init, unattended upgrades).
var runnerHttpRule = {
  name: 'allow-internet-http'
  properties: {
    priority: 150
    direction: 'Outbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: 'VirtualNetwork'
    sourcePortRange: '*'
    destinationAddressPrefix: 'Internet'
    destinationPortRange: '80'
  }
}

resource nsgFunc 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${vnetName}-func-integration'
  location: location
  tags: tags
  properties: {
    securityRules: concat(vnetOnlyInbound, integrationOutbound, [ denyAllOutbound ])
  }
}

resource nsgLogic 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${vnetName}-logic-integration'
  location: location
  tags: tags
  properties: {
    securityRules: concat(vnetOnlyInbound, integrationOutbound, [ logicNodeRule, denyAllOutbound ])
  }
}

resource nsgPe 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${vnetName}-private-endpoints'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'allow-vnet-https-smb'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: 'VirtualNetwork'
          destinationPortRanges: [ '443', '445' ]
        }
      }
      {
        name: 'deny-all-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
      denyAllOutbound
    ]
  }
}

resource nsgRunner 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${vnetName}-runner'
  location: location
  tags: tags
  properties: {
    securityRules: concat(vnetOnlyInbound, integrationOutbound, [ runnerHttpRule, denyAllOutbound ])
  }
}

// Strict tier: send everything that leaves the VNet through the firewall (10.5).
resource routeTable 'Microsoft.Network/routeTables@2024-05-01' = if (isStrict) {
  name: 'rt-${vnetName}-egress'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'default-via-firewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: firewallPrivateIp
        }
      }
    ]
  }
}

var routeRef = isStrict ? { id: routeTable.id } : null

var baseSubnets = [
  {
    name: 'snet-func-integration'
    properties: {
      addressPrefix: funcPrefix
      networkSecurityGroup: { id: nsgFunc.id }
      natGateway: natRef
      routeTable: routeRef
      defaultOutboundAccess: false
      delegations: [
        {
          name: 'flex-consumption'
          properties: { serviceName: 'Microsoft.App/environments' }
        }
      ]
    }
  }
  {
    name: 'snet-logic-integration'
    properties: {
      addressPrefix: logicPrefix
      networkSecurityGroup: { id: nsgLogic.id }
      natGateway: natRef
      routeTable: routeRef
      defaultOutboundAccess: false
      delegations: [
        {
          name: 'logic-app-standard'
          properties: { serviceName: 'Microsoft.Web/serverFarms' }
        }
      ]
    }
  }
  {
    name: 'snet-private-endpoints'
    properties: {
      addressPrefix: pePrefix
      networkSecurityGroup: { id: nsgPe.id }
      privateEndpointNetworkPolicies: 'Enabled'
      defaultOutboundAccess: false
    }
  }
  {
    // 10.7: the runner egresses the same way as the apps, so it also gets the NAT gateway or the firewall route.
    name: 'snet-runner'
    properties: {
      addressPrefix: runnerPrefix
      networkSecurityGroup: { id: nsgRunner.id }
      natGateway: natRef
      routeTable: routeRef
      defaultOutboundAccess: false
    }
  }
]

// Firewall Basic needs both subnets, at least /26 each, with no NSG or custom route table.
var firewallSubnets = [
  {
    name: 'AzureFirewallSubnet'
    properties: {
      addressPrefix: firewallPrefix
      defaultOutboundAccess: false
    }
  }
  {
    name: 'AzureFirewallManagementSubnet'
    properties: {
      addressPrefix: firewallMgmtPrefix
      defaultOutboundAccess: false
    }
  }
]

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ addressSpace ] }
    subnets: isStrict ? concat(baseSubnets, firewallSubnets) : baseSubnets
  }
}

output vnetId string = vnet.id
output vnetName string = vnet.name
output funcSubnetId string = '${vnet.id}/subnets/snet-func-integration'
output logicSubnetId string = '${vnet.id}/subnets/snet-logic-integration'
output privateEndpointSubnetId string = '${vnet.id}/subnets/snet-private-endpoints'
output runnerSubnetId string = '${vnet.id}/subnets/snet-runner'
output firewallSubnetId string = isStrict ? '${vnet.id}/subnets/AzureFirewallSubnet' : ''
output firewallMgmtSubnetId string = isStrict ? '${vnet.id}/subnets/AzureFirewallManagementSubnet' : ''
output firewallPrivateIp string = isStrict ? firewallPrivateIp : ''
output funcPrefix string = funcPrefix
output logicPrefix string = logicPrefix
output runnerPrefix string = runnerPrefix
output nsgIds array = [ nsgFunc.id, nsgLogic.id, nsgPe.id, nsgRunner.id ]
