// Role assignments on the client's Sentinel workspace (DESIGN.md 8). Deployed at the workspace's resource group.

@minLength(4)
@maxLength(63)
param workspaceName string

@description('id-soar-responder principal ID.')
@minLength(36)
@maxLength(36)
param responderPrincipalId string

@description('Logic App system-assigned identity principal ID.')
@minLength(36)
@maxLength(36)
param logicAppPrincipalId string

var sentinelResponder = '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
var logAnalyticsReader = '73c42c96-874c-492b-b04d-ab87d138a893'

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

var assignments = [
  // Logic App: the Sentinel incident trigger (connector authenticated with the system-assigned identity).
  { principalId: logicAppPrincipalId, role: sentinelResponder, note: 'Logic App Sentinel connector' }
  // Responder: incident comments, tags and close.
  { principalId: responderPrincipalId, role: sentinelResponder, note: 'Responder incident write-back' }
  // Responder: KQL on ThreatIntelIndicators, SigninLogs and SoarAudit_CL.
  { principalId: responderPrincipalId, role: logAnalyticsReader, note: 'Responder KQL lookups' }
]

resource grants 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for a in assignments: {
  name: guid(workspace.id, a.principalId, a.role)
  scope: workspace
  properties: {
    principalId: a.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', a.role)
    description: '${a.note} (DESIGN.md 8).'
  }
}]
