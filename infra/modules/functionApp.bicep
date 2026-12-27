// Responder Function app (DESIGN.md 5.3, 9.1, 10.4): Flex Consumption, .NET 10 isolated, public network access
// off, VNet integration (Flex routes all outbound through the VNet), Easy Auth with Entra, identity-based
// storage, HTTPS only, TLS 1.2, basic publishing off.
//
// Flex Consumption specifics (learn.microsoft.com/azure/azure-functions/flex-consumption-plan and
// functions-app-settings#flex-consumption-plan-deprecations):
//   - runtime and version live in functionAppConfig.runtime, not FUNCTIONS_WORKER_RUNTIME.
//   - no FTP at all ("FTPS not supported"), so ftpsState isn't set; basic publishing is still switched off.
//   - WEBSITE_TIME_ZONE isn't supported, so timer schedules run in UTC.
//   - the deployment package is a blob in the func storage account, read with id-soar-responder.

@minLength(1)
param location string

@minLength(2)
@maxLength(60)
param name string

@minLength(1)
param planName string

@allowed([ 'standard', 'strict', 'none' ])
param tier string

@description('snet-func-integration resource ID. Empty for tier none.')
param subnetId string = ''

@description('id-soar-responder resource ID.')
@minLength(1)
param identityId string

@description('id-soar-responder client ID.')
@minLength(36)
@maxLength(36)
param identityClientId string

@minLength(3)
@maxLength(24)
param storageAccountName string

@minLength(1)
param deploymentContainerUrl string

@description('Client ID of the responder app registration (Easy Auth audience owner).')
@minLength(36)
@maxLength(36)
param responderAppClientId string

@description('Application ID URI of the responder app registration.')
@minLength(1)
param responderAppIdUri string

@description('Logic App system-assigned identity: client ID (allowed client application).')
@minLength(36)
@maxLength(36)
param logicAppClientId string

@description('Logic App system-assigned identity: object ID (allowed identity).')
@minLength(36)
@maxLength(36)
param logicAppPrincipalId string

@description('Deploy identity allowed to call the responder for the smoke test: client ID and object ID. Empty: nobody but the Logic App.')
param smokeTestClientId string = ''
param smokeTestPrincipalId string = ''

@description('tier none only: Logic App outbound IPs, comma-separated, allowed alongside the LogicApps service tag.')
param logicAppOutboundIps string = ''

@description('Merged app settings (name to value), built in main.bicep.')
param appSettings object

param appInsightsConnectionString string

@minValue(1)
@maxValue(1000)
param maximumInstanceCount int = 10

@allowed([ 512, 2048, 4096 ])
param instanceMemoryMB int = 2048

param tags object = {}

var isPrivate = tier != 'none'
var callerClientIds = concat([ logicAppClientId ], empty(smokeTestClientId) ? [] : [ smokeTestClientId ])
var callerPrincipalIds = concat([ logicAppPrincipalId ], empty(smokeTestPrincipalId) ? [] : [ smokeTestPrincipalId ])

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  name: planName
  location: location
  tags: tags
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}

// tier none (test and demo only, never for clients): public endpoint restricted to the LogicApps service tag.
// Logic App Standard outbound traffic comes from App Service outbound IPs, which that tag is not documented
// to cover, so the app's own outbound IPs are allowed too.
var noneOutboundIps = empty(logicAppOutboundIps) ? [] : split(logicAppOutboundIps, ',')
var noneRestrictions = concat([
  {
    name: 'LogicApps'
    action: 'Allow'
    priority: 100
    tag: 'ServiceTag'
    ipAddress: 'LogicApps'
  }
], map(noneOutboundIps, (ip, i) => {
  name: 'logic-out-${i}'
  action: 'Allow'
  priority: 200 + i
  tag: 'Default'
  ipAddress: '${trim(ip)}/32'
}))

resource app 'Microsoft.Web/sites@2024-11-01' = {
  name: name
  location: location
  tags: tags
  kind: 'functionapp,linux'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    clientCertEnabled: false
    publicNetworkAccess: isPrivate ? 'Disabled' : 'Enabled'
    virtualNetworkSubnetId: isPrivate ? subnetId : null
    keyVaultReferenceIdentity: identityId
    siteConfig: {
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      http20Enabled: true
      ipSecurityRestrictionsDefaultAction: 'Deny'
      ipSecurityRestrictions: isPrivate ? [] : noneRestrictions
      scmIpSecurityRestrictionsUseMain: false
      scmIpSecurityRestrictionsDefaultAction: isPrivate ? 'Deny' : 'Allow'
      cors: { allowedOrigins: [] }
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: deploymentContainerUrl
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: identityId
          }
        }
      }
      runtime: {
        name: 'dotnet-isolated'
        version: '10.0'
      }
      scaleAndConcurrency: {
        maximumInstanceCount: maximumInstanceCount
        instanceMemoryMB: instanceMemoryMB
      }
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

resource settings 'Microsoft.Web/sites/config@2024-11-01' = {
  parent: app
  name: 'appsettings'
  properties: union(appSettings, {
    // Identity-based host storage (Durable Functions uses the same connection). Shared key is off.
    AzureWebJobsStorage__accountName: storageAccountName
    AzureWebJobsStorage__credential: 'managedidentity'
    AzureWebJobsStorage__clientId: identityClientId
    APPLICATIONINSIGHTS_CONNECTION_STRING: appInsightsConnectionString
    APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'Authorization=AAD;ClientId=${identityClientId}'
    // Easy Auth tenant restriction on the tid claim (learn.microsoft.com/azure/app-service/configure-authentication-provider-aad).
    WEBSITE_AUTH_AAD_ALLOWED_TENANTS: tenant().tenantId
  })
}

// Easy Auth (10.4): every request needs an Entra token for the responder app registration, from the client
// tenant, issued to the Logic App's managed identity (or the deploy identity, when the smoke test is on).
// allowedApplications checks appid/azp against the client ID; allowedPrincipals.identities checks oid against the
// object ID, and a caller must pass both. The responder checks
// the same claims again in code (CallerAuthorizer), plus the Responder.Invoke role, which Easy Auth doesn't. Managed identity tokens are v1 by default (the app registration's
// accessTokenAcceptedVersion), so the audience is the Application ID URI and the caller is in appid.
resource auth 'Microsoft.Web/sites/config@2024-11-01' = {
  parent: app
  name: 'authsettingsV2'
  properties: {
    platform: { enabled: true }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'Return401'
    }
    httpSettings: {
      requireHttps: true
    }
    login: {
      tokenStore: { enabled: false }
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: responderAppClientId
          // Tenant-restricted issuer. To verify: Easy Auth accepts v1 (sts.windows.net) managed identity tokens
          // with the v2.0 issuer configured, as Microsoft documents for single-tenant apps.
          openIdIssuer: '${environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'
        }
        validation: {
          allowedAudiences: [
            responderAppIdUri
            responderAppClientId
          ]
          defaultAuthorizationPolicy: {
            allowedApplications: callerClientIds
            allowedPrincipals: {
              identities: callerPrincipalIds
            }
          }
          jwtClaimChecks: {
            allowedClientApplications: callerClientIds
          }
        }
      }
    }
  }
}

output id string = app.id
output name string = app.name
output defaultHostName string = app.properties.defaultHostName
