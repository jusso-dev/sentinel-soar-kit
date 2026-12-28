// Sentinel SOAR kit: one deployment per client environment, at the SOAR resource group (DESIGN.md 12).
//
// Network tiers (DESIGN.md 10):
//   standard  VNet integration, private endpoints, NSGs, NAT gateway egress.
//   strict    standard plus Azure Firewall Basic with an FQDN allowlist and route tables on both integration
//             subnets. Needs a /23 address space.
//   none      TEST AND DEMO ONLY, NEVER FOR CLIENTS. No VNet: the Function app is public, restricted to the
//             LogicApps service tag (plus the Logic App's own outbound IPs) and Easy Auth; the Logic App has no
//             private endpoint; storage, Key Vault and telemetry keep public endpoints. DESIGN.md 10.3.
//
// Deployment order the pipeline must follow (scripts/ and .github/workflows/ own the commands):
//   1. Deploy this file with deployAutomationRules=false.
//   2. Zip deploy infra/workflows/ to the Logic App, then set the Key Vault secrets approval-workflow-url and
//      post-card-workflow-url from listCallbackUrl, then restart the Function app.
//   3. Deploy this file again with deployAutomationRules=true (Sentinel checks the playbooks exist).
//   seedWorkflowUrlSecrets=true writes the two workflow URL secrets as a placeholder (new environments only);
//   the pipeline passes false once the approval workflow exists, so a redeploy keeps the real URLs.
//
// Deploy identity rights this file needs (DESIGN.md 8 lists Contributor and RBAC Administrator):
//   - Contributor and Role Based Access Control Administrator on the SOAR resource group.
//   - Resource Policy Contributor and Locks Contributor on the SOAR resource group, for policy.bicep and
//     locks.bicep (Contributor can't write Microsoft.Authorization). Or set deployPolicy/deployLocks false and
//     have a client admin deploy them once.
//   - Microsoft Sentinel Contributor, Log Analytics Contributor (to create SoarAudit_CL) and RBAC Administrator
//     on the Sentinel workspace.

targetScope = 'resourceGroup'

// ---------------------------------------------------------------------------------------------------------
// Parameters (contract shared with scripts/ConvertTo-AppSettings.ps1 and clients/<name>/params.*.bicepparam)
// ---------------------------------------------------------------------------------------------------------

@description('Short client name, same as clients/<name>/ (schema pattern ^[a-z0-9][a-z0-9-]{1,30}$).')
@minLength(2)
@maxLength(31)
param clientName string

@allowed([ 'dev', 'pilot', 'prod' ])
param environment string

@description('Region. Must be the Sentinel workspace\'s region (DESIGN.md 10.2).')
param location string = resourceGroup().location

@description('Network tier (DESIGN.md 10). none is for test and demo only and never for clients.')
@allowed([ 'standard', 'strict', 'none' ])
param tier string

@description('SOAR VNet address space: /24 or larger for standard, /23 or larger for strict. Ignored for none.')
param addressSpace string

@description('Resource ID of the client\'s Sentinel (Log Analytics) workspace.')
@minLength(1)
param sentinelWorkspaceResourceId string

@description('Client ID of the responder app registration (created by the client admin\'s script).')
@minLength(36)
@maxLength(36)
param responderAppClientId string

@description('Application ID URI of the responder app registration, for example api://soar-responder-<client>.')
@minLength(1)
param responderAppIdUri string

@description('Teams team (group) ID that holds the SOC channel.')
@minLength(36)
@maxLength(36)
param teamsTeamId string

@description('SOC channel ID, for example 19:abc...@thread.tacv2.')
@minLength(1)
param teamsChannelId string

@description('Priority channel for break-glass and other priority cards. Empty means the SOC channel.')
param priorityChannelId string = ''

@description('Entra object ID of the on-call owner assigned to High incidents (7.3). Empty: tag only.')
param onCallOwnerObjectId string = ''

@description('Break-glass account UPNs or Entra object IDs (7.7).')
param breakGlassAccounts array = []

@description('Entra role template IDs that count as privileged for 7.8. Default: the responder\'s 12 protected roles.')
param protectedRoleIds array = [
  '62e90394-69f5-4237-9190-012177145e10' // Global Administrator
  'e8611ab8-c189-46e8-94e1-60213ab1f814' // Privileged Role Administrator
  '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' // Privileged Authentication Administrator
  '194ae4cb-b126-40b2-bd5b-6091b380977d' // Security Administrator
  '29232cdf-9323-42fd-ade2-1d097af3e4de' // Exchange Administrator
  'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' // SharePoint Administrator
  'fe930be7-5e62-47db-91af-98c3a49a38b1' // User Administrator
  '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' // Application Administrator
  '158c047a-c907-4556-b7ef-446551a6b5f7' // Cloud Application Administrator
  'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' // Conditional Access Administrator
  'c4e39bd9-1100-46d3-8c65-fb160da0071f' // Authentication Administrator
  '3a2c62db-5318-420d-8d74-23affee5d9d5' // Intune Administrator
]

@description('quickWins from soar.config.json. Missing keys mean on.')
param quickWins object = {}

@description('Object ID of the deploy service principal (gh-deploy-<client>). Gets the set-only secret writer role on the SOAR vault, to store the workflow URLs. Empty skips it.')
param deployPrincipalObjectId string = ''

@description('GUID of the "SOAR Key Vault Secret Writer" custom role (output of infra/onboarding/secretWriterRole.bicep).')
param deployVaultWriterRoleId string = ''

@description('Git SHA of the release, stamped on audit rows (Soar__GitSha).')
param gitSha string = 'unknown'

@secure()
@description('GitHub runner registration token. Only used when deployRunner is true and the VM is created. Never stored.')
param runnerRegistrationToken string = ''

@description('Flattened Soar__* settings from scripts/ConvertTo-AppSettings.ps1. Infra-derived settings override these.')
param soarAppSettings object = {}

// Optional parameters beyond the contract.

@description('Deploy the self-hosted runner VM (10.7) on this run. Set true once, with a fresh registration token, then back to false: Azure rejects customData changes on an existing VM. Not available for tier none.')
param deployRunner bool = false

@description('SSH public key for the runner admin user (reachable only from inside the VNet). Required when deployRunner is true.')
param runnerSshPublicKey string = ''

@description('URL of the private deployment repository the runner registers to. Required when deployRunner is true. Never a public repository.')
param runnerRepoUrl string = ''

@description('Deploy the Sentinel automation rules. False on the first pass, before the workflows are zip deployed.')
param deployAutomationRules bool = true

@description('Whether Sentinel sends this environment its incidents. Pilot and prod of one client read the same workspace: only one of them can own the kit\'s Sentinel rules, or each incident is handled twice, or by whichever was deployed last. False deploys everything else.')
param handlesIncidents bool = true

@description('Write placeholder values to the two workflow URL secrets, which resets the real URLs and stops approvals. Only the pipeline sets it, for a new environment.')
param seedWorkflowUrlSecrets bool = false

@description('Application (client) ID of the deploy identity, so the pipeline\'s smoke test can call the responder. Used together with deployPrincipalObjectId. Empty: only the Logic App can call it.')
param smokeTestClientId string = ''

@description('Allow the AzureConnectors service tag on the Logic App (Teams "wait for a response" callback; DESIGN.md 10.3, to verify). Uncomment-style toggle: leave false until the dev tenant shows it\'s needed.')
param allowAzureConnectorsTag bool = false

@description('Resource ID of the client\'s central private DNS resource group (network.centralPrivateDnsResourceGroupId). Empty: zones are created in the SOAR resource group.')
param centralPrivateDnsResourceGroupId string = ''

@description('Extra FQDNs for the strict-tier firewall (network.egressAllowlistAdditions).')
param egressAllowlistAdditions array = []

@description('Add the client\'s Sentinel workspace to the AMPLS so the responder\'s KQL stays private (10.6; to verify side effects). False: the responder can still query it, and anything else in Azure Monitor its identity may read.')
param amplsIncludeSentinelWorkspace bool = true

@description('Email addresses for the MSP on-call action group (DESIGN.md 15).')
param alertEmailAddresses array = []

@description('Object ID of the "Azure Security Insights" service principal in the client tenant, so automation rules can run the playbooks. Empty: a client admin grants it in the portal.')
param sentinelAutomationPrincipalObjectId string = ''

@description('Assign Azure Policy (needs Resource Policy Contributor).')
param deployPolicy bool = true

@description('Policy effect: true Deny, false Audit.')
param enforcePolicy bool = true

@description('Create CanNotDelete locks (needs Locks Contributor). Locks also stop ARM pruning deployment history, so prune it manually.')
param deployLocks bool = true

@description('Turn on Defender for App Service, Key Vault and Resource Manager at subscription level (needs subscription rights; onboarding question 17). Defender for Storage is always enabled per account.')
param enableDefenderSubscriptionPlans bool = false

@description('Defender for Storage on the two SOAR storage accounts (DESIGN.md 10.8). Leave on for clients; dev can turn it off to save cost.')
param enableDefenderForStorage bool = true

@description('Flex Consumption maximum instance count.')
@minValue(1)
@maxValue(1000)
param functionMaximumInstanceCount int = 10

param tags object = {}

// ---------------------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------------------

var isPrivate = tier != 'none'
var isStrict = tier == 'strict'
var suffix = take(uniqueString(resourceGroup().id, clientName, environment), 6)
var compact = take(replace(clientName, '-', ''), 9)
var envShort = environment == 'prod' ? 'p' : 't'
var envSuffix = environment == 'prod' ? '' : '-${environment}'

var names = {
  vnet: 'vnet-soar-${clientName}${envSuffix}'
  nat: 'ng-soar-${clientName}${envSuffix}'
  firewall: 'afw-soar-${clientName}${envSuffix}'
  identity: 'id-soar-responder${envSuffix}'
  keyVault: 'kv-soar-${compact}${envShort}${suffix}'
  funcStorage: 'stsoarfn${compact}${envShort}${suffix}'
  logicStorage: 'stsoarla${compact}${envShort}${suffix}'
  logicShare: 'la-soar-${clientName}${envSuffix}-content'
  functionApp: 'func-soar-${clientName}${envSuffix}-${suffix}'
  functionPlan: 'asp-func-soar-${clientName}${envSuffix}'
  logicApp: 'la-soar-${clientName}${envSuffix}-${suffix}'
  logicPlan: 'asp-la-soar-${clientName}${envSuffix}'
  telemetryWorkspace: 'law-soar-telemetry${envSuffix}'
  appInsights: 'appi-soar-${clientName}${envSuffix}'
  ampls: 'ampls-soar-${clientName}${envSuffix}'
  dce: 'dce-soar-audit-${clientName}${envSuffix}'
  dcr: 'dcr-soar-audit-${clientName}${envSuffix}'
  runner: 'vm-soar-runner-${clientName}${envSuffix}'
  prefix: 'soar-${clientName}${envSuffix}'
}

var allTags = union({
  'soar-kit': 'true'
  'soar-client': clientName
  'soar-environment': environment
  'soar-network-tier': tier
}, tags)

var wsParts = split(sentinelWorkspaceResourceId, '/')
var wsSubscriptionId = wsParts[2]
var wsResourceGroup = wsParts[4]
var wsName = wsParts[8]

var useCentralDns = !empty(centralPrivateDnsResourceGroupId)
// The DNS module's scope must resolve at compile time, so it always takes resourceGroup(sub, rg); without a
// central DNS resource group those are this deployment's own.
var dnsParts = split(useCentralDns ? centralPrivateDnsResourceGroupId : resourceGroup().id, '/')

// Default (non-"secure unique") host names are deterministic, which breaks the Logic App <-> Function cycle.
var functionHostName = '${names.functionApp}.azurewebsites.net'
var responderBaseUrl = 'https://${functionHostName}'

func quickWinOn(quickWins object, key string) bool => quickWins[?key] ?? true

resource sentinelWorkspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: wsName
  scope: resourceGroup(wsSubscriptionId, wsResourceGroup)
}

// ---------------------------------------------------------------------------------------------------------
// Identity, network
// ---------------------------------------------------------------------------------------------------------

module identity 'modules/identity.bicep' = {
  name: 'soar-identity'
  params: {
    location: location
    name: names.identity
    tags: allTags
  }
}

module nat 'modules/natGateway.bicep' = if (tier == 'standard') {
  name: 'soar-nat'
  params: {
    location: location
    name: names.nat
    tags: allTags
  }
}

module network 'modules/network.bicep' = if (isPrivate) {
  name: 'soar-network'
  params: {
    location: location
    vnetName: names.vnet
    addressSpace: addressSpace
    tier: isStrict ? 'strict' : 'standard'
    natGatewayId: tier == 'standard' ? nat!.outputs.id : ''
    tags: allTags
  }
}

module privateDns 'modules/privateDns.bicep' = if (isPrivate) {
  name: 'soar-private-dns'
  scope: resourceGroup(dnsParts[2], dnsParts[4])
  params: {
    vnetId: network!.outputs.vnetId
    createZones: !useCentralDns
    linkName: names.vnet
    tags: allTags
  }
}

// ---------------------------------------------------------------------------------------------------------
// Data: storage, Key Vault, telemetry, audit
// ---------------------------------------------------------------------------------------------------------

module storage 'modules/storage.bicep' = {
  name: 'soar-storage'
  params: {
    location: location
    funcStorageName: names.funcStorage
    logicStorageName: names.logicStorage
    logicContentShareName: names.logicShare
    isPrivate: isPrivate
    tags: allTags
  }
}

module keyVault 'modules/keyVault.bicep' = {
  name: 'soar-keyvault'
  params: {
    location: location
    name: names.keyVault
    isPrivate: isPrivate
    seedWorkflowUrlSecrets: seedWorkflowUrlSecrets
    tags: allTags
  }
}

module monitoring 'modules/monitoring.bicep' = {
  name: 'soar-monitoring'
  params: {
    location: location
    workspaceName: names.telemetryWorkspace
    appInsightsName: names.appInsights
    isPrivate: isPrivate
    tags: allTags
  }
}

module audit 'modules/auditTable.bicep' = {
  name: 'soar-audit'
  params: {
    location: location
    dceName: names.dce
    dcrName: names.dcr
    sentinelWorkspaceResourceId: sentinelWorkspaceResourceId
    responderPrincipalId: identity.outputs.principalId
    isPrivate: isPrivate
    tags: allTags
  }
}

module ampls 'modules/ampls.bicep' = if (isPrivate) {
  name: 'soar-ampls'
  params: {
    name: names.ampls
    telemetryWorkspaceId: monitoring.outputs.workspaceId
    appInsightsId: monitoring.outputs.appInsightsId
    auditDceId: audit.outputs.dceId
    sentinelWorkspaceId: amplsIncludeSentinelWorkspace ? sentinelWorkspaceResourceId : ''
    tags: allTags
  }
}

module firewall 'modules/firewall.bicep' = if (isStrict) {
  name: 'soar-firewall'
  params: {
    location: location
    name: names.firewall
    subnetId: network!.outputs.firewallSubnetId
    managementSubnetId: network!.outputs.firewallMgmtSubnetId
    funcPrefix: network!.outputs.funcPrefix
    logicPrefix: network!.outputs.logicPrefix
    runnerPrefix: network!.outputs.runnerPrefix
    auditDceHost: replace(replace(audit.outputs.dceEndpoint, 'https://', ''), '/', '')
    egressAllowlistAdditions: egressAllowlistAdditions
    tags: allTags
  }
}

// ---------------------------------------------------------------------------------------------------------
// Apps. The Logic App goes first: the Function's Easy Auth needs its identity, and the Logic App only needs
// the Function's (deterministic) host name.
// ---------------------------------------------------------------------------------------------------------

module logicApp 'modules/logicAppStandard.bicep' = {
  name: 'soar-logic-app'
  // The content share and host storage are private: endpoints and DNS must exist before the app starts.
  dependsOn: [ storageEndpointsModule ]
  params: {
    location: location
    name: names.logicApp
    planName: names.logicPlan
    tier: tier
    subnetId: isPrivate ? network!.outputs.logicSubnetId : ''
    storageAccountName: storage.outputs.logicName
    contentShareName: storage.outputs.logicContentShareName
    responderBaseUrl: responderBaseUrl
    responderAppIdUri: responderAppIdUri
    teamsTeamId: teamsTeamId
    teamsChannelId: teamsChannelId
    priorityChannelId: priorityChannelId
    appInsightsConnectionString: monitoring.outputs.connectionString
    allowAzureConnectorsTag: allowAzureConnectorsTag
    tags: allTags
  }
}

// Infra-derived settings. They win over soarAppSettings (union: later keys overwrite).
//
// The caller list starts at 100, so it adds to callers.allowedAppIds in soar.config.json (0, 1, ...) instead of
// replacing its first entry. .NET reads every index into one list, whatever the gaps.
var smokeTest = !empty(smokeTestClientId) && !empty(deployPrincipalObjectId)
//
// Pilot and prod write to the same audit table, so only the one that handles incidents posts the weekly report. The name
// is spelled as ConvertTo-AppSettings.ps1 writes it, so it replaces that setting.
var infraSettings = union(smokeTest ? { Soar__Callers__AllowedAppIds__101: smokeTestClientId } : {}, handlesIncidents ? {} : { Soar__quickWins__weeklyReport: 'false' }, {
  Soar__TenantId: tenant().tenantId
  Soar__GitSha: gitSha
  Soar__Clients__ManagedIdentityClientId: identity.outputs.clientId
  Soar__Clients__SentinelWorkspaceId: sentinelWorkspace.properties.customerId
  Soar__Callers__AllowedWorkspaceResourceId: sentinelWorkspaceResourceId
  Soar__Clients__AuditEndpoint: audit.outputs.dceEndpoint
  Soar__Clients__AuditRuleId: audit.outputs.dcrImmutableId
  Soar__Clients__StateTableEndpoint: storage.outputs.funcTableEndpoint
  // Written by GitOps (sync-playbooks.yml), read by the responder every minute. No file yet means no JSON playbooks.
  Soar__Clients__PlaybookBundleUrl: '${storage.outputs.contentContainerUrl}/playbooks.json'
  // Managed identity tokens carry the identity's client (application) ID in appid (v1) or azp (v2); the object
  // ID never appears there. CallerAuthorizer reads azp, then appid.
  Soar__Callers__AllowedAppIds__100: logicApp.outputs.clientId
  Soar__Clients__ApprovalWorkflowUrl: '@Microsoft.KeyVault(SecretUri=${keyVault.outputs.approvalSecretUri})'
  Soar__Clients__PostCardWorkflowUrl: '@Microsoft.KeyVault(SecretUri=${keyVault.outputs.postCardSecretUri})'
})

// The weekly report timer reads %Soar:Report:Schedule% at host start, so the setting must always exist.
// Flex Consumption has no WEBSITE_TIME_ZONE: the schedule is UTC. Monday 08:00 AEST is Sunday 22:00 UTC.
var defaultSettings = {
  Soar__Report__Schedule: '0 0 22 * * 0'
}

module functionApp 'modules/functionApp.bicep' = {
  name: 'soar-function-app'
  // Roles first (identity-based storage, Key Vault references), then private storage reachable.
  dependsOn: [ rbac, storageEndpointsModule ]
  params: {
    location: location
    name: names.functionApp
    planName: names.functionPlan
    tier: tier
    subnetId: isPrivate ? network!.outputs.funcSubnetId : ''
    identityId: identity.outputs.id
    identityClientId: identity.outputs.clientId
    storageAccountName: storage.outputs.funcName
    deploymentContainerUrl: storage.outputs.deploymentContainerUrl
    responderAppClientId: responderAppClientId
    responderAppIdUri: responderAppIdUri
    logicAppClientId: logicApp.outputs.clientId
    logicAppPrincipalId: logicApp.outputs.principalId
    smokeTestClientId: smokeTest ? smokeTestClientId : ''
    smokeTestPrincipalId: smokeTest ? deployPrincipalObjectId : ''
    logicAppOutboundIps: isPrivate ? '' : logicApp.outputs.possibleOutboundIpAddresses
    appSettings: union(defaultSettings, soarAppSettings, infraSettings)
    appInsightsConnectionString: monitoring.outputs.connectionString
    maximumInstanceCount: functionMaximumInstanceCount
    tags: allTags
  }
}

// ---------------------------------------------------------------------------------------------------------
// Private endpoints (private tiers only)
// ---------------------------------------------------------------------------------------------------------

var storageServices = [ 'blob', 'queue', 'table', 'file' ]

var storageEndpoints = isPrivate ? flatten([
  map(storageServices, svc => {
    name: '${names.funcStorage}-${svc}'
    resourceId: storage.outputs.funcId
    groupId: svc
    zoneIds: [ privateDns!.outputs[svc] ]
  })
  map(storageServices, svc => {
    name: '${names.logicStorage}-${svc}'
    resourceId: storage.outputs.logicId
    groupId: svc
    zoneIds: [ privateDns!.outputs[svc] ]
  })
]) : []

module storageEndpointsModule 'modules/privateEndpoints.bicep' = if (isPrivate) {
  name: 'soar-pe-storage'
  params: {
    location: location
    subnetId: network!.outputs.privateEndpointSubnetId
    endpoints: storageEndpoints
    tags: allTags
  }
}

module appEndpoints 'modules/privateEndpoints.bicep' = if (isPrivate) {
  name: 'soar-pe-apps'
  params: {
    location: location
    subnetId: network!.outputs.privateEndpointSubnetId
    endpoints: [
      {
        name: names.functionApp
        resourceId: functionApp.outputs.id
        groupId: 'sites'
        zoneIds: [ privateDns!.outputs.sites ]
      }
      {
        name: names.logicApp
        resourceId: logicApp.outputs.id
        groupId: 'sites'
        zoneIds: [ privateDns!.outputs.sites ]
      }
      {
        name: names.keyVault
        resourceId: keyVault.outputs.id
        groupId: 'vault'
        zoneIds: [ privateDns!.outputs.vault ]
      }
      {
        name: names.ampls
        resourceId: ampls!.outputs.id
        groupId: 'azuremonitor'
        zoneIds: [
          privateDns!.outputs.monitor
          privateDns!.outputs.oms
          privateDns!.outputs.ods
          privateDns!.outputs.agentsvc
          privateDns!.outputs.blob
        ]
      }
    ]
    tags: allTags
  }
}

// ---------------------------------------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------------------------------------

module rbac 'modules/rbac.bicep' = {
  name: 'soar-rbac'
  params: {
    responderPrincipalId: identity.outputs.principalId
    logicAppPrincipalId: logicApp.outputs.principalId
    funcStorageName: storage.outputs.funcName
    contentContainerName: storage.outputs.contentContainerName
    keyVaultName: keyVault.outputs.name
    appInsightsName: monitoring.outputs.appInsightsName
    deployPrincipalObjectId: deployPrincipalObjectId
    deployVaultWriterRoleId: deployVaultWriterRoleId
    sentinelAutomationPrincipalObjectId: sentinelAutomationPrincipalObjectId
  }
}

module rbacWorkspace 'modules/rbacWorkspace.bicep' = {
  name: 'soar-rbac-workspace'
  scope: resourceGroup(wsSubscriptionId, wsResourceGroup)
  params: {
    workspaceName: wsName
    responderPrincipalId: identity.outputs.principalId
    logicAppPrincipalId: logicApp.outputs.principalId
  }
}

// ---------------------------------------------------------------------------------------------------------
// Sentinel content
// ---------------------------------------------------------------------------------------------------------

module analyticsRules 'modules/sentinelAnalyticsRules.bicep' = if (handlesIncidents) {
  name: 'soar-analytics-rules'
  scope: resourceGroup(wsSubscriptionId, wsResourceGroup)
  dependsOn: [ audit ]
  params: {
    workspaceName: wsName
    breakGlassAccounts: breakGlassAccounts
    protectedRoleIds: protectedRoleIds
    enableBreakGlass: quickWinOn(quickWins, 'breakGlassPage')
    enablePrivilegedRole: quickWinOn(quickWins, 'privilegedRoleOutsidePim')
    enableOAuthConsent: quickWinOn(quickWins, 'riskyOAuthConsent')
    enableAuditAlerts: true
  }
}

module automationRules 'modules/sentinelAutomationRules.bicep' = if (deployAutomationRules && handlesIncidents) {
  name: 'soar-automation-rules'
  scope: resourceGroup(wsSubscriptionId, wsResourceGroup)
  dependsOn: [ rbac, rbacWorkspace ]
  params: {
    workspaceName: wsName
    logicAppId: logicApp.outputs.id
    quickWins: quickWins
    onCallOwnerObjectId: onCallOwnerObjectId
    breakGlassRuleId: analyticsRules!.outputs.breakGlassRuleId
    privilegedRoleRuleId: analyticsRules!.outputs.privilegedRoleRuleId
    oauthConsentRuleId: analyticsRules!.outputs.oauthConsentRuleId
    auditRuleIds: analyticsRules!.outputs.auditRuleIds
  }
}

// ---------------------------------------------------------------------------------------------------------
// Operations: monitoring alerts, diagnostics, Defender, policy, locks, runner
// ---------------------------------------------------------------------------------------------------------

module alerts 'modules/monitoringAlerts.bicep' = {
  name: 'soar-alerts'
  params: {
    location: location
    namePrefix: names.prefix
    functionAppName: functionApp.outputs.name
    logicAppId: logicApp.outputs.id
    appInsightsId: monitoring.outputs.appInsightsId
    sentinelWorkspaceResourceId: sentinelWorkspaceResourceId
    alertEmailAddresses: alertEmailAddresses
    handlesIncidents: handlesIncidents
    tags: allTags
  }
}

module workbook 'modules/workbook.bicep' = {
  name: 'soar-workbook'
  params: {
    location: location
    displayName: 'SOAR operations: ${clientName}${envSuffix}'
    sentinelWorkspaceResourceId: sentinelWorkspaceResourceId
    tags: allTags
  }
}

module diagnostics 'modules/diagnostics.bicep' = {
  name: 'soar-diagnostics'
  params: {
    sentinelWorkspaceResourceId: sentinelWorkspaceResourceId
    functionAppName: functionApp.outputs.name
    logicAppName: logicApp.outputs.name
    keyVaultName: keyVault.outputs.name
    storageAccountNames: [ storage.outputs.funcName, storage.outputs.logicName ]
    nsgNames: isPrivate ? map(network!.outputs.nsgIds, id => last(split(id, '/'))) : []
    firewallName: isStrict ? firewall!.outputs.name : ''
  }
}

module defenderStorage 'modules/defenderForStorage.bicep' = if (enableDefenderForStorage) {
  name: 'soar-defender-storage'
  params: {
    storageAccountNames: [ storage.outputs.funcName, storage.outputs.logicName ]
  }
}

module defenderPlans 'modules/defenderForCloud.bicep' = if (enableDefenderSubscriptionPlans) {
  name: 'soar-defender-plans'
  scope: subscription()
}

// After the apps, so the per-resource exemptions can be created before a later run is evaluated.
module policy 'modules/policy.bicep' = if (deployPolicy) {
  name: 'soar-policy'
  dependsOn: [ appEndpoints, storageEndpointsModule ]
  params: {
    location: location
    logicAppId: logicApp.outputs.id
    logicStorageId: storage.outputs.logicId
    isPrivate: isPrivate
    enforce: enforcePolicy
    namePrefix: names.prefix
  }
}

module locks 'modules/locks.bicep' = if (deployLocks) {
  name: 'soar-locks'
  dependsOn: [ functionApp, diagnostics, policy ]
  params: {
    vnetName: isPrivate ? network!.outputs.vnetName : ''
  }
}

module runner 'modules/runner.bicep' = if (deployRunner && isPrivate) {
  name: 'soar-runner'
  // Strict tier: the VM installs and registers itself on first boot, through the firewall. Without this it can boot first,
  // with its only route out pointing at a firewall that isn't there yet, and never register.
  dependsOn: [ firewall ]
  params: {
    location: location
    name: names.runner
    subnetId: network!.outputs.runnerSubnetId
    adminSshPublicKey: runnerSshPublicKey
    registrationToken: runnerRegistrationToken
    repoUrl: runnerRepoUrl
    labels: 'soar-deploy,${clientName},${environment}'
    killSwitchLabels: 'soar-killswitch,${clientName},${environment}'
    tags: allTags
  }
}

// ---------------------------------------------------------------------------------------------------------
// Outputs (contract: scripts/ and the deploy workflow read these)
// ---------------------------------------------------------------------------------------------------------

output functionAppName string = functionApp.outputs.name
output functionAppHostName string = functionApp.outputs.defaultHostName
output logicAppName string = logicApp.outputs.name
output keyVaultName string = keyVault.outputs.name
output responderIdentityPrincipalId string = identity.outputs.principalId
output responderIdentityClientId string = identity.outputs.clientId
output logicAppPrincipalId string = logicApp.outputs.principalId
output auditDcrImmutableId string = audit.outputs.dcrImmutableId
output auditDceEndpoint string = audit.outputs.dceEndpoint

// Extra outputs.
@description('Storage account and container for the JSON playbook bundle (read by sync-playbooks.yml).')
output contentStorageAccountName string = storage.outputs.funcName
output contentContainerName string = storage.outputs.contentContainerName

@description('The SOAR operations workbook.')
output workbookId string = workbook.outputs.id

@description('Logic App system-assigned identity client ID (the appid in its tokens).')
output logicAppClientId string = logicApp.outputs.clientId

// Aliases and pass-throughs read by .github/workflows/deploy-client.yml.
output responderPrincipalId string = identity.outputs.principalId
output responderAppClientId string = responderAppClientId
output responderAppIdUri string = responderAppIdUri

@description('Fixed egress IP for Conditional Access on the deploy identity (10.9). Empty for tier none.')
output egressPublicIp string = tier == 'standard' ? nat!.outputs.publicIp : (isStrict ? firewall!.outputs.egressPublicIp : '')
