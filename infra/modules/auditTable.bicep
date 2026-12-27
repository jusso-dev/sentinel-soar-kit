// Audit path for SoarAudit_CL (DESIGN.md 9.5): the table on the Sentinel workspace, a DCE and a DCR with stream
// Custom-SoarAudit_CL, and Monitoring Metrics Publisher on the DCR for id-soar-responder.
//
// The DCE and DCR live in the SOAR resource group (DESIGN.md 4). They must be in the Sentinel workspace's
// region, which 10.2 already requires of the whole deployment.
//
// Columns are exactly 9.5 and match Soar.Core.Audit.AuditRecord. The stream name matches
// Soar:Clients:AuditStreamName.

@minLength(1)
param location string
@minLength(1)
param dceName string
@minLength(1)
param dcrName string

@description('Client Sentinel workspace resource ID.')
@minLength(1)
param sentinelWorkspaceResourceId string

@description('Principal ID of id-soar-responder.')
@minLength(36)
@maxLength(36)
param responderPrincipalId string

@description('False only for tier none: the DCE stays public. Private tiers reach it through AMPLS.')
param isPrivate bool

@minValue(4)
@maxValue(730)
param retentionInDays int = 90

@minValue(4)
@maxValue(4383)
param totalRetentionInDays int = 730

param tags object = {}

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'IncidentId', type: 'string' }
  { name: 'Playbook', type: 'string' }
  { name: 'Action', type: 'string' }
  { name: 'Target', type: 'string' }
  { name: 'Mode', type: 'string' }
  { name: 'Decision', type: 'string' }
  { name: 'ApprovedBy', type: 'string' }
  { name: 'Result', type: 'string' }
  { name: 'ErrorCode', type: 'string' }
  { name: 'CorrelationId', type: 'string' }
  { name: 'IdempotencyKey', type: 'string' }
  { name: 'DurationMs', type: 'long' }
  { name: 'GitSha', type: 'string' }
]

var wsParts = split(sentinelWorkspaceResourceId, '/')
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

module schema 'auditTableSchema.bicep' = {
  name: 'soar-audit-table'
  scope: resourceGroup(wsParts[2], wsParts[4])
  params: {
    workspaceName: wsParts[8]
    columns: columns
    retentionInDays: retentionInDays
    totalRetentionInDays: totalRetentionInDays
  }
}

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: dceName
  location: location
  tags: tags
  properties: {
    description: 'Sentinel SOAR kit audit ingestion.'
    networkAcls: {
      publicNetworkAccess: isPrivate ? 'Disabled' : 'Enabled'
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  tags: tags
  dependsOn: [ schema ]
  properties: {
    description: 'Sentinel SOAR kit: SoarAudit_CL through the Logs Ingestion API.'
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      'Custom-SoarAudit_CL': { columns: columns }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinel'
          workspaceResourceId: sentinelWorkspaceResourceId
        }
      ]
    }
    dataFlows: [
      {
        streams: [ 'Custom-SoarAudit_CL' ]
        destinations: [ 'sentinel' ]
        transformKql: 'source'
        outputStream: 'Custom-SoarAudit_CL'
      }
    ]
  }
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, responderPrincipalId, monitoringMetricsPublisher)
  scope: dcr
  properties: {
    principalId: responderPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
    description: 'id-soar-responder writes SoarAudit_CL rows (DESIGN.md 8).'
  }
}

output dceId string = dce.id
output dceEndpoint string = dce.properties.logsIngestion.endpoint
output dcrId string = dcr.id
output dcrImmutableId string = dcr.properties.immutableId
