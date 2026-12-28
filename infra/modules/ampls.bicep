// Azure Monitor Private Link Scope (DESIGN.md 10.6). PrivateOnly for ingestion and query, so the SOAR VNet
// can only reach Azure Monitor resources in this scope. Queries are Open when the client's Sentinel workspace is left out
// of it: PrivateOnly would then cut the responder off from threat intelligence, related incidents and alert entities.
//
// Scoped resources: the telemetry workspace, App Insights, the audit DCE and, optionally, the client's
// Sentinel workspace (so the responder's KQL and audit ingestion stay private). Adding the Sentinel workspace
// doesn't change its own public access settings, but AMPLS changes Azure Monitor DNS for the whole linked
// VNet. To verify (DESIGN.md 19): no side effects for other VNets.

@minLength(1)
@maxLength(63)
param name string
@minLength(1)
param telemetryWorkspaceId string
@minLength(1)
param appInsightsId string
@minLength(1)
param auditDceId string

@description('Client Sentinel workspace resource ID. Empty to leave it out of the scope.')
param sentinelWorkspaceId string = ''

param tags object = {}

resource scope 'Microsoft.Insights/privateLinkScopes@2023-06-01-preview' = {
  name: name
  location: 'global'
  tags: tags
  properties: {
    accessModeSettings: {
      ingestionAccessMode: 'PrivateOnly'
      queryAccessMode: empty(sentinelWorkspaceId) ? 'Open' : 'PrivateOnly'
    }
  }
}

var linked = concat([
  { name: 'telemetry-workspace', id: telemetryWorkspaceId }
  { name: 'app-insights', id: appInsightsId }
  { name: 'audit-dce', id: auditDceId }
], empty(sentinelWorkspaceId) ? [] : [ { name: 'sentinel-workspace', id: sentinelWorkspaceId } ])

resource scoped 'Microsoft.Insights/privateLinkScopes/scopedResources@2023-06-01-preview' = [for item in linked: {
  parent: scope
  name: item.name
  properties: {
    linkedResourceId: item.id
  }
}]

output id string = scope.id
