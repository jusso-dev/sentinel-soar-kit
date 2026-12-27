// Logic App Standard (DESIGN.md 5.2, 5.5, 10.3): WS1 plan, one app holding every thin workflow, VNet
// integration with all outbound routed through the VNet, a private endpoint (privateEndpoints.bicep), and the
// public endpoint restricted to the AzureSentinel service tag. Workflows are files under infra/workflows/,
// zip deployed by the pipeline; this module creates the app, its settings and the managed API connections.
//
// Identities: system-assigned only. It authenticates the Sentinel connector and the HTTP calls to the
// responder. Host storage uses a connection string because Workflow Service Plan apps can't run with storage
// key access disabled (see storage.bicep).

@minLength(1)
param location string

@minLength(2)
@maxLength(60)
param name string

@minLength(1)
param planName string

@allowed([ 'standard', 'strict', 'none' ])
param tier string

@description('snet-logic-integration resource ID. Empty for tier none.')
param subnetId string = ''

@minLength(3)
@maxLength(24)
param storageAccountName string

@minLength(3)
@maxLength(63)
param contentShareName string

@description('Responder base URL without a trailing slash, for example https://func-soar-x.azurewebsites.net.')
@minLength(1)
param responderBaseUrl string

@description('Application ID URI of the responder app registration. The HTTP actions request tokens for it.')
@minLength(1)
param responderAppIdUri string

@minLength(36)
@maxLength(36)
param teamsTeamId string

@minLength(1)
param teamsChannelId string

@description('Priority channel for post-card when priority is true. Empty means the SOC channel.')
param priorityChannelId string = ''

param appInsightsConnectionString string

@description('Also allow the AzureConnectors service tag. The Teams "wait for a response" callback comes from the managed connector service, so approvals probably need this (DESIGN.md 10.3, to verify).')
param allowAzureConnectorsTag bool = false

param tags object = {}

var isPrivate = tier != 'none'

resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' existing = {
  name: storageAccountName
}

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  name: planName
  location: location
  tags: tags
  kind: 'elastic'
  sku: { name: 'WS1', tier: 'WorkflowStandard' }
  properties: {
    maximumElasticWorkerCount: 3
    zoneRedundant: false
  }
}

// Managed API connections. azuresentinel uses the Logic App's managed identity. teams and office365 are
// created unauthenticated: the client's service account (svc-soar-teams) authorises them once in the portal
// (API connection > Edit API connection > Authorize). Nothing secret is stored here.
var sentinelApiId = subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
var teamsApiId = subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'teams')
var office365ApiId = subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'office365')

// BCP187 and BCP089: the Bicep type for Microsoft.Web/connections@2016-06-01 lacks 'kind' and
// 'parameterValueSet'. Both are what Microsoft documents for Standard managed-identity connections
// (learn.microsoft.com/azure/logic-apps/authenticate-with-managed-identity, "ARM template for API connections").
resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'azuresentinel-${name}'
  location: location
  tags: tags
  #disable-next-line BCP187
  kind: 'V2'
  properties: {
    displayName: 'Microsoft Sentinel (managed identity)'
    api: { id: sentinelApiId }
    #disable-next-line BCP089
    parameterValueSet: {
      name: 'managedIdentityAuth'
      values: {}
    }
  }
}

resource teamsConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'teams-${name}'
  location: location
  tags: tags
  #disable-next-line BCP187
  kind: 'V2'
  properties: {
    displayName: 'Teams (svc-soar-teams, authorise manually)'
    api: { id: teamsApiId }
  }
}

resource office365Connection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'office365-${name}'
  location: location
  tags: tags
  #disable-next-line BCP187
  kind: 'V2'
  properties: {
    displayName: 'Office 365 Outlook (svc-soar-teams, authorise manually)'
    api: { id: office365ApiId }
  }
}

resource app 'Microsoft.Web/sites@2024-11-01' = {
  name: name
  location: location
  tags: tags
  kind: 'functionapp,workflowapp'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    clientCertEnabled: false
    // Stays Enabled: Sentinel calls the trigger from Microsoft's own service, not from the VNet. Inbound is
    // limited by the access restrictions below; the VNet reaches the app through its private endpoint.
    publicNetworkAccess: 'Enabled'
    virtualNetworkSubnetId: isPrivate ? subnetId : null
    outboundVnetRouting: isPrivate ? { allTraffic: true, contentShareTraffic: true } : null
    siteConfig: {
      netFrameworkVersion: 'v8.0'
      use32BitWorkerProcess: false
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      vnetRouteAllEnabled: isPrivate
      // tier none is test and demo only: no VNet path for the Function app to reach the request triggers,
      // so the main site stays open (the triggers are still SAS-signed). Never for clients.
      ipSecurityRestrictionsDefaultAction: isPrivate ? 'Deny' : 'Allow'
      ipSecurityRestrictions: isPrivate ? concat([
        {
          name: 'AzureSentinel'
          description: 'Sentinel automation rules call the incident triggers (DESIGN.md 10.3).'
          action: 'Allow'
          priority: 100
          tag: 'ServiceTag'
          ipAddress: 'AzureSentinel'
        }
      ], allowAzureConnectorsTag ? [
        {
          name: 'AzureConnectors'
          description: 'Managed connector callbacks, for example Teams wait for a response (DESIGN.md 10.3, to verify).'
          action: 'Allow'
          priority: 110
          tag: 'ServiceTag'
          ipAddress: 'AzureConnectors'
        }
      ] : []) : []
      // Deployment goes through the private endpoint from the runner (10.7). tier none deploys from anywhere.
      scmIpSecurityRestrictionsUseMain: false
      scmIpSecurityRestrictionsDefaultAction: isPrivate ? 'Deny' : 'Allow'
      cors: { allowedOrigins: [] }
    }
  }
}

resource ftpPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: app
  name: 'ftp'
  properties: { allow: false }
}

resource scmPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: app
  name: 'scm'
  properties: { allow: false }
}

// The key is read at deploy time and only lands in the app settings; it's never written to a file or output.
var storageConnectionString = 'DefaultEndpointsProtocol=https;AccountName=${storage.name};AccountKey=${storage.listKeys().keys[0].value};EndpointSuffix=${environment().suffixes.storage}'

// BCP053: connectionRuntimeUrl is a documented read-only property of Microsoft.Web/connections
// (learn.microsoft.com/azure/logic-apps/create-single-tenant-workflows-azure-portal) that the Bicep type lacks.
#disable-next-line BCP053
var sentinelRuntimeUrl = sentinelConnection.properties.connectionRuntimeUrl
#disable-next-line BCP053
var teamsRuntimeUrl = teamsConnection.properties.connectionRuntimeUrl
#disable-next-line BCP053
var office365RuntimeUrl = office365Connection.properties.connectionRuntimeUrl

resource appSettings 'Microsoft.Web/sites/config@2024-11-01' = {
  parent: app
  name: 'appsettings'
  properties: union({
    FUNCTIONS_EXTENSION_VERSION: '~4'
    FUNCTIONS_WORKER_RUNTIME: 'dotnet'
    APP_KIND: 'workflowApp'
    AzureFunctionsJobHost__extensionBundle__id: 'Microsoft.Azure.Functions.ExtensionBundle.Workflows'
    AzureFunctionsJobHost__extensionBundle__version: '[1.*, 2.0.0)'
    AzureWebJobsStorage: storageConnectionString
    WEBSITE_CONTENTAZUREFILECONNECTIONSTRING: storageConnectionString
    WEBSITE_CONTENTSHARE: contentShareName
    APPLICATIONINSIGHTS_CONNECTION_STRING: appInsightsConnectionString
    APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'Authorization=AAD'

    // Read by infra/workflows/parameters.json and connections.json.
    SOAR_RESPONDER_BASE_URL: responderBaseUrl
    SOAR_RESPONDER_AUDIENCE: responderAppIdUri
    TEAMS_TEAM_ID: teamsTeamId
    TEAMS_CHANNEL_ID: teamsChannelId
    TEAMS_PRIORITY_CHANNEL_ID: empty(priorityChannelId) ? teamsChannelId : priorityChannelId
    WORKFLOWS_SUBSCRIPTION_ID: subscription().subscriptionId
    WORKFLOWS_LOCATION_NAME: location
    azuresentinel_apiId: sentinelApiId
    azuresentinel_connectionId: sentinelConnection.id
    azuresentinel_connectionRuntimeUrl: sentinelRuntimeUrl
    teams_apiId: teamsApiId
    teams_connectionId: teamsConnection.id
    teams_connectionRuntimeUrl: teamsRuntimeUrl
    office365_apiId: office365ApiId
    office365_connectionId: office365Connection.id
    office365_connectionRuntimeUrl: office365RuntimeUrl
  }, isPrivate ? {
    // Content share over the VNet, and skip the control-plane share check that can't reach private storage.
    // The share is created by storage.bicep. To verify on first deployment.
    WEBSITE_CONTENTOVERVNET: '1'
    WEBSITE_SKIP_CONTENTSHARE_VALIDATION: '1'
  } : {})
}

// Access policies let the Logic App's system-assigned identity use each connection at runtime.
// BCP081: Microsoft.Web/connections/accessPolicies has no published Bicep types; the shape is from
// learn.microsoft.com/azure/logic-apps/authenticate-with-managed-identity.
var connections = [ sentinelConnection.name, teamsConnection.name, office365Connection.name ]
// Referencing .name makes Bicep add the dependency on each connection.

#disable-next-line BCP081
resource accessPolicies 'Microsoft.Web/connections/accessPolicies@2016-06-01' = [for conn in connections: {
  name: '${conn}/${name}-system'
  location: location
  properties: {
    principal: {
      type: 'ActiveDirectory'
      identity: {
        tenantId: tenant().tenantId
        objectId: app.identity.principalId
      }
    }
  }
}]

// The client ID (application ID) of the system-assigned identity. Tokens it gets carry this value in the
// appid (v1) or azp (v2) claim, so it's what Easy Auth's allowed client applications and
// Soar__Callers__AllowedAppIds expect, not the object ID.
resource systemIdentity 'Microsoft.ManagedIdentity/identities@2023-01-31' existing = {
  scope: app
  name: 'default'
}

output id string = app.id
output name string = app.name
output defaultHostName string = app.properties.defaultHostName
output principalId string = app.identity.principalId
output clientId string = systemIdentity.properties.clientId
output possibleOutboundIpAddresses string = app.properties.possibleOutboundIpAddresses
