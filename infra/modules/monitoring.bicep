// Telemetry (DESIGN.md 10.6): a small dedicated Log Analytics workspace (law-soar-telemetry) and a
// workspace-based Application Insights component, reached through AMPLS. Public ingestion and query are off in
// the private tiers, and local (key) auth is off so only Entra-authenticated telemetry is accepted.
//
// Alerts live in monitoringAlerts.bicep: they need the Function and Logic App IDs, and those apps need the
// connection string from here, so one module would make a dependency cycle.

@minLength(1)
param location string

@description('Telemetry workspace name. DESIGN.md 10.6 calls it law-soar-telemetry.')
@minLength(4)
@maxLength(63)
param workspaceName string

@minLength(1)
@maxLength(260)
param appInsightsName string

@description('False only for tier none.')
param isPrivate bool

@minValue(30)
@maxValue(730)
param retentionInDays int = 30

param tags object = {}

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: retentionInDays
    publicNetworkAccessForIngestion: isPrivate ? 'Disabled' : 'Enabled'
    publicNetworkAccessForQuery: isPrivate ? 'Disabled' : 'Enabled'
    features: {
      disableLocalAuth: true
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  tags: tags
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: workspace.id
    IngestionMode: 'LogAnalytics'
    DisableLocalAuth: true
    publicNetworkAccessForIngestion: isPrivate ? 'Disabled' : 'Enabled'
    publicNetworkAccessForQuery: isPrivate ? 'Disabled' : 'Enabled'
  }
}

output workspaceId string = workspace.id
output appInsightsId string = appInsights.id
output appInsightsName string = appInsights.name
output connectionString string = appInsights.properties.ConnectionString
