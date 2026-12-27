// The SOAR operations workbook (DESIGN.md 15): what the kit did, who approved it, what it saved, and what's still in
// DryRun. Reads SoarAudit_CL and SecurityIncident in the client's Sentinel workspace, so a reader needs only Log
// Analytics access there. Edit infra/workbooks/soar-operations.json, not the deployed copy: a deployment overwrites it.
//
// It lives in the SOAR resource group, because the deploy identity's Sentinel role covers the workspace, not its
// resource group. Open it from Azure Monitor > Workbooks, or the workbookId output.

@minLength(1)
param location string
@minLength(1)
param displayName string

@description('Client Sentinel workspace resource ID.')
@minLength(1)
param sentinelWorkspaceResourceId string

param tags object = {}

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  // A stable GUID, so a redeploy updates the workbook instead of adding another.
  name: guid(resourceGroup().id, displayName, 'soar-operations')
  location: location
  tags: tags
  kind: 'shared'
  properties: {
    displayName: displayName
    description: 'What the SOAR kit did, who approved it, and what is still in DryRun.'
    category: 'sentinel'
    version: 'Notebook/1.0'
    sourceId: sentinelWorkspaceResourceId
    serializedData: replace(loadTextContent('../workbooks/soar-operations.json'), '__WORKSPACE_ID__', sentinelWorkspaceResourceId)
  }
}

output id string = workbook.id
