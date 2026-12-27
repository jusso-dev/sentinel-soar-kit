// Phishing starter (samples/phishing-starter/DESIGN.md): one Function, one Logic App, one approval email.
// Deploy into the resource group that holds the Sentinel workspace, in a test tenant first:
//   az deployment group create -g <workspace-rg> -f samples/phishing-starter/infra/main.bicep \
//     -p workspaceName=<workspace> approverEmail=<you@yourtenant>
// The deployer needs Owner (or Contributor + User Access Administrator) on the resource group, and in Entra
// the right to grant Graph application permissions (Privileged Role Administrator, or Cloud Application
// Administrator plus AppRoleAssignment.ReadWrite.All). Nothing here holds a secret.
//
// Not production: public endpoint (Easy Auth only), no VNet, no Key Vault, no App Insights, no kill switch,
// no audit table. The kit itself (infra/main.bicep) has all of those.

extension 'br:mcr.microsoft.com/bicep/extensions/microsoftgraph/v1.0:1.0.0'

@description('Existing Sentinel (Log Analytics) workspace in this resource group.')
param workspaceName string

@description('Who gets the approval email. A single user mailbox: actionable messages do not work for shared or group mailboxes.')
param approverEmail string

@description('Short lower-case name used in every resource name.')
@minLength(2)
@maxLength(12)
param prefix string = 'phish'

param location string = resourceGroup().location

@description('Start in DryRun: the function says what it would delete and deletes nothing. Redeploy with false to act.')
param dryRun bool = true

@description('Create the Sentinel automation rule. Turn off if the workspace already runs the kit\'s respond-email playbook.')
param deployAutomationRule bool = true

@description('Give Sentinel (the Azure Security Insights app) permission to run playbooks in this resource group. Turn off if it already has it ("Manage playbook permissions" in Sentinel settings), or the deployment fails with RoleAssignmentExists.')
param grantSentinelPlaybookPermission bool = true

var suffix = uniqueString(resourceGroup().id, prefix)
var storagePrefix = replace(toLower(prefix), '-', '')
var functionAppName = 'func-${prefix}-${suffix}'
var functionRoute = 'phish/soft-delete'

// Built-in role and app IDs (Microsoft-published, the same in every tenant).
var roles = {
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
  sentinelAutomationContributor: 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'
}
var graphAppId = '00000003-0000-0000-c000-000000000000'
var securityInsightsAppId = '98785600-1bb7-4fb9-b9fa-19afe2c8a360'

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

// ---------------------------------------------------------------------------------------------------------------
// Identities: one for the Logic App (Sentinel, the function call), one for the function (Graph, storage).

resource logicIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-logic'
  location: location
}

resource functionIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-func'
  location: location
}

// ---------------------------------------------------------------------------------------------------------------
// Function app: Flex Consumption, .NET 10 isolated, identity-based storage, Easy Auth in front.

resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: take('st${storagePrefix}${suffix}', 24)
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

resource packages 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: 'app-package'
}

resource functionStorageRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, functionIdentity.id, roles.storageBlobDataOwner)
  scope: storage
  properties: {
    principalId: functionIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageBlobDataOwner)
  }
}

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  name: 'plan-${prefix}-${suffix}'
  location: location
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}

resource functionApp 'Microsoft.Web/sites@2024-11-01' = {
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${functionIdentity.id}': {} }
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      cors: { allowedOrigins: [] }
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${packages.name}'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: functionIdentity.id
          }
        }
      }
      runtime: { name: 'dotnet-isolated', version: '10.0' }
      scaleAndConcurrency: { maximumInstanceCount: 40, instanceMemoryMB: 512 }
    }
  }
}

resource functionFtpPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: functionApp
  name: 'ftp'
  properties: { allow: false }
}

resource functionScmPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: functionApp
  name: 'scm'
  properties: { allow: false }
}

resource functionSettings 'Microsoft.Web/sites/config@2024-11-01' = {
  parent: functionApp
  name: 'appsettings'
  properties: {
    AzureWebJobsStorage__accountName: storage.name
    AzureWebJobsStorage__credential: 'managedidentity'
    AzureWebJobsStorage__clientId: functionIdentity.properties.clientId
    AZURE_CLIENT_ID: functionIdentity.properties.clientId
    WEBSITE_AUTH_AAD_ALLOWED_TENANTS: tenant().tenantId
    Phish__DryRun: string(dryRun)
  }
}

// Easy Auth: only the Logic App's identity gets in. This is the pattern Microsoft documents for a workflow
// calling a function with a managed identity and no app registration of your own: the token audience is
// Azure Resource Manager and the allowed client is the Logic App identity. The kit uses its own app
// registration and an app role instead (docs/architecture.md, Identity).
resource functionAuth 'Microsoft.Web/sites/config@2024-11-01' = {
  parent: functionApp
  name: 'authsettingsV2'
  properties: {
    platform: { enabled: true }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'Return401'
    }
    httpSettings: { requireHttps: true }
    login: { tokenStore: { enabled: false } }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: logicIdentity.properties.clientId
          // Managed identity tokens are v1, issued by sts.windows.net.
          openIdIssuer: 'https://sts.windows.net/${tenant().tenantId}/'
        }
        validation: {
          allowedAudiences: [ environment().resourceManager ]
          defaultAuthorizationPolicy: {
            allowedApplications: [ logicIdentity.properties.clientId ]
            allowedPrincipals: { identities: [ logicIdentity.properties.principalId ] }
          }
          jwtClaimChecks: {
            allowedClientApplications: [ logicIdentity.properties.clientId ]
          }
        }
      }
    }
  }
}

// Graph application permission for the function identity: soft delete through Defender for Office 365.
resource graph 'Microsoft.Graph/servicePrincipals@v1.0' existing = {
  appId: graphAppId
}

resource functionGraphRole 'Microsoft.Graph/appRoleAssignedTo@v1.0' = {
  resourceId: graph.id
  principalId: functionIdentity.properties.principalId
  appRoleId: filter(graph.appRoles, r => r.value == 'SecurityAnalyzedMessage.ReadWrite.All')[0].id
}

// ---------------------------------------------------------------------------------------------------------------
// Logic App (Consumption) and its two connections.

// Sentinel connector, authenticated with the Logic App's managed identity. The connector offers several sign-in
// types, so Microsoft documents parameterValueSet managedIdentityAuth for it (kind V1 for Consumption). BCP187
// and BCP089: the Bicep type for connections@2016-06-01 lacks both properties.
resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'azuresentinel-${prefix}'
  location: location
  #disable-next-line BCP187
  kind: 'V1'
  properties: {
    displayName: 'Microsoft Sentinel (managed identity)'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel') }
    #disable-next-line BCP089
    parameterValueSet: {
      name: 'managedIdentityAuth'
      values: {}
    }
  }
}

// Office 365 Outlook cannot use a managed identity. It is created unauthorised; sign in once in the portal
// (API connections > office365-<prefix> > Edit API connection > Authorize) as the mailbox that sends the
// approval emails.
resource office365Connection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'office365-${prefix}'
  location: location
  #disable-next-line BCP187
  kind: 'V1'
  properties: {
    displayName: 'Office 365 Outlook (authorise once in the portal)'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'office365') }
  }
}

resource logicApp 'Microsoft.Logic/workflows@2019-05-01' = {
  name: 'la-${prefix}-soft-delete'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${logicIdentity.id}': {} }
  }
  properties: {
    state: 'Enabled'
    definition: loadJsonContent('../logicapp/workflow.json')
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            id: sentinelConnection.properties.api.id
            connectionId: sentinelConnection.id
            connectionName: sentinelConnection.name
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
                identity: logicIdentity.id
              }
            }
          }
          office365: {
            id: office365Connection.properties.api.id
            connectionId: office365Connection.id
            connectionName: office365Connection.name
          }
        }
      }
      approverEmail: { value: approverEmail }
      functionUrl: { value: 'https://${functionApp.properties.defaultHostName}/api/${functionRoute}' }
      functionAudience: { value: environment().resourceManager }
      identityId: { value: logicIdentity.id }
    }
  }
}

// The Logic App identity reads the incident trigger and writes comments.
resource logicSentinelRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, logicIdentity.id, roles.sentinelResponder)
  scope: workspace
  properties: {
    principalId: logicIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelResponder)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Sentinel runs the Logic App when a phishing incident is created.

resource securityInsights 'Microsoft.Graph/servicePrincipals@v1.0' existing = {
  appId: securityInsightsAppId
}

resource sentinelRunsPlaybook 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (grantSentinelPlaybookPermission) {
  name: guid(resourceGroup().id, securityInsightsAppId, roles.sentinelAutomationContributor)
  properties: {
    principalId: securityInsights.id
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelAutomationContributor)
  }
}

resource automationRule 'Microsoft.SecurityInsights/automationRules@2025-09-01' = if (deployAutomationRule) {
  scope: workspace
  name: guid(workspace.id, 'phishing-starter')
  dependsOn: [ sentinelRunsPlaybook ]
  properties: {
    displayName: 'Phishing starter: approve, then soft delete'
    order: 60
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      // No condition on the title: the Defender portal names incidents itself and renames them. An incident with no email
      // on it ends in the Logic App without asking anyone.
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'AlertProductNames'
            operator: 'Contains'
            propertyValues: [ 'Microsoft Defender for Office 365', 'Office 365 Advanced Threat Protection' ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: logicApp.id
          tenantId: tenant().tenantId
        }
      }
    ]
  }
}

output functionAppName string = functionApp.name
output logicAppName string = logicApp.name
output office365ConnectionName string = office365Connection.name
