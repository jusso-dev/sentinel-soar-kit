// SoarAudit_CL table on the client's Sentinel workspace (DESIGN.md 9.5). Deployed at the workspace's resource
// group by auditTable.bicep, because the table is a child of the workspace.
//
// Creating a table needs Microsoft.OperationalInsights/workspaces/tables/write, which Microsoft Sentinel
// Contributor doesn't grant. The deploy identity needs Log Analytics Contributor on the workspace, or a client
// admin deploys this once.

@minLength(4)
@maxLength(63)
param workspaceName string

@description('Columns, shared with the DCR stream declaration so the two can never drift.')
@minLength(1)
param columns array

@minValue(4)
@maxValue(730)
param retentionInDays int

@minValue(4)
@maxValue(4383)
param totalRetentionInDays int

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2025-02-01' = {
  parent: workspace
  name: 'SoarAudit_CL'
  properties: {
    plan: 'Analytics'
    retentionInDays: retentionInDays
    totalRetentionInDays: totalRetentionInDays
    schema: {
      name: 'SoarAudit_CL'
      description: 'Sentinel SOAR kit: one row per automated action (DESIGN.md 9.5).'
      columns: columns
    }
  }
}

output name string = table.name
