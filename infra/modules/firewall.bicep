// Strict tier egress (DESIGN.md 10.5, 10.7): Azure Firewall Basic with an FQDN allowlist. Network rules allow
// nothing, so anything not matched below is denied and logged.
//
// To verify in the dev tenant (DESIGN.md 19): Firewall Basic throughput in the client's region, the regional
// Defender for Endpoint API host, and the full set of hosts Logic App Standard needs for managed connectors
// when all outbound traffic is routed through the VNet.

@minLength(1)
param location string

@minLength(1)
@maxLength(56)
param name string

@description('AzureFirewallSubnet resource ID.')
@minLength(1)
param subnetId string

@description('AzureFirewallManagementSubnet resource ID.')
@minLength(1)
param managementSubnetId string

@minLength(1)
param funcPrefix string
@minLength(1)
param logicPrefix string
@minLength(1)
param runnerPrefix string

@description('Host name of the audit data collection endpoint, for example dce-x-abcd.australiaeast-1.ingest.monitor.azure.com. Normally reached privately through AMPLS; listed as a fallback per 10.5.')
param auditDceHost string = ''

@description('Extra FQDNs from network.egressAllowlistAdditions in soar.config.json, allowed for the responder.')
param egressAllowlistAdditions array = []

param tags object = {}

var loginHost = replace(replace(az.environment().authentication.loginEndpoint, 'https://', ''), '/', '')
var armHost = replace(replace(az.environment().resourceManager, 'https://', ''), '/', '')

// 10.5: the responder's API endpoints.
var responderFqdns = concat([
  loginHost
  'graph.microsoft.com'
  'api.security.microsoft.com'
  armHost
], empty(auditDceHost) ? [] : [ auditDceHost ], egressAllowlistAdditions)

// Logic App Standard: managed connector runtime (connectionRuntimeUrl hosts), plus token and ARM endpoints.
// To verify: whether more platform hosts are needed with route-all on Workflow Standard.
var logicFqdns = [
  loginHost
  armHost
  '*.common.logic-azure.com'
  '*.azure-apim.net'
]

// Where GitHub keeps job logs, summaries and artifacts: the exact accounts from https://api.github.com/meta
// (domains.actions), checked 24-12-2026. Not *.blob.*, which would let the runner send data to anyone's storage account.
var actionsResultsFqdns = map(concat(range(0, 20), range(30, 20)), i => 'productionresultssa${i}.blob.${az.environment().suffixes.storage}')

// 10.7: GitHub runner hosts, plus the package sources the runner's cloud-init uses and what the deploy job calls.
var runnerHttpsFqdns = concat(actionsResultsFqdns, [
  'github.com'
  'api.github.com'
  'codeload.github.com'
  '*.actions.githubusercontent.com'
  'objects.githubusercontent.com'
  'objects-origin.githubusercontent.com'
  'github-releases.githubusercontent.com'
  'release-assets.githubusercontent.com'
  'pkg.actions.githubusercontent.com'
  loginHost
  armHost
  'packages.microsoft.com'
  'dot.net'
  'builds.dotnet.microsoft.com'
  'aka.ms'
  'azcliprod.blob.${az.environment().suffixes.storage}'
  // az bicep install, Test-AppRoles.ps1, and Install-PSResource.
  'downloads.bicep.azure.com'
  'graph.microsoft.com'
  'www.powershellgallery.com'
  'cdn.powershellgallery.com'
])

var runnerHttpFqdns = [
  'azure.archive.ubuntu.com'
  'archive.ubuntu.com'
  'security.ubuntu.com'
]

resource pipData 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${name}-data'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Regional' }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource pipMgmt 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${name}-mgmt'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Regional' }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource policy 'Microsoft.Network/firewallPolicies@2024-05-01' = {
  name: 'afwp-${name}'
  location: location
  tags: tags
  properties: {
    sku: { tier: 'Basic' }
    threatIntelMode: 'Alert'
  }
}

resource rules 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2024-05-01' = {
  parent: policy
  name: 'soar-egress'
  properties: {
    priority: 200
    ruleCollections: [
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'allow-fqdn'
        priority: 200
        action: { type: 'Allow' }
        rules: [
          {
            ruleType: 'ApplicationRule'
            name: 'responder-apis'
            sourceAddresses: [ funcPrefix ]
            protocols: [ { protocolType: 'Https', port: 443 } ]
            targetFqdns: responderFqdns
          }
          {
            ruleType: 'ApplicationRule'
            name: 'logic-app-connectors'
            sourceAddresses: [ logicPrefix ]
            protocols: [ { protocolType: 'Https', port: 443 } ]
            targetFqdns: logicFqdns
          }
          {
            ruleType: 'ApplicationRule'
            name: 'runner-https'
            sourceAddresses: [ runnerPrefix ]
            protocols: [ { protocolType: 'Https', port: 443 } ]
            targetFqdns: runnerHttpsFqdns
          }
          {
            ruleType: 'ApplicationRule'
            name: 'runner-ubuntu-archive'
            sourceAddresses: [ runnerPrefix ]
            protocols: [ { protocolType: 'Http', port: 80 } ]
            targetFqdns: runnerHttpFqdns
          }
        ]
      }
    ]
  }
}

resource firewall 'Microsoft.Network/azureFirewalls@2024-05-01' = {
  name: name
  location: location
  tags: tags
  dependsOn: [ rules ]
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Basic' }
    firewallPolicy: { id: policy.id }
    ipConfigurations: [
      {
        name: 'data'
        properties: {
          subnet: { id: subnetId }
          publicIPAddress: { id: pipData.id }
        }
      }
    ]
    managementIpConfiguration: {
      name: 'management'
      properties: {
        subnet: { id: managementSubnetId }
        publicIPAddress: { id: pipMgmt.id }
      }
    }
  }
}

output id string = firewall.id
output name string = firewall.name
output egressPublicIp string = pipData.properties.ipAddress
