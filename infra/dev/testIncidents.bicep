// DEV AND TEST ONLY, NEVER FOR CLIENTS. Real Sentinel incidents without Defender licences (docs/dev-testing.md).
//
// scripts/dev/Send-SoarTestIncident.ps1 writes one row to SoarTest_CL through the Logs Ingestion API. A scheduled
// analytics rule turns each row into one alert and one incident, with the row's title, severity and entities.
// Dev automation rules route the incident to a playbook by the "[playbook]" tag in its title, because Sentinel
// incidents report the product "Microsoft Sentinel", which the kit's product-based rules (by design) ignore.
//
// Deploy at the Sentinel workspace's resource group, after main.bicep's pass 2 (the playbooks must exist):
//   az deployment group create -g <workspace rg> -f infra/dev/testIncidents.bicep -p workspaceName=... logicAppId=... senderPrincipalId=...

@minLength(4)
@maxLength(63)
param workspaceName string

@minLength(1)
param location string = resourceGroup().location

@description('SOAR Logic App resource ID (main.bicep output logicAppName, as a full ID).')
@minLength(1)
param logicAppId string

@description('Object ID of the person or identity that sends test rows (Monitoring Metrics Publisher on the DCR).')
@minLength(36)
@maxLength(36)
param senderPrincipalId string

@allowed([ 'User', 'ServicePrincipal', 'Group' ])
param senderPrincipalType string = 'User'

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'Title', type: 'string' }
  { name: 'Severity', type: 'string' }
  { name: 'UserId', type: 'string' }
  { name: 'UserName', type: 'string' }
  { name: 'UserUPNSuffix', type: 'string' }
  { name: 'HostName', type: 'string' }
  { name: 'IpAddress', type: 'string' }
  { name: 'Url', type: 'string' }
  { name: 'FileHash', type: 'string' }
  { name: 'AppId', type: 'string' }
  { name: 'AppName', type: 'string' }
  { name: 'NetworkMessageId', type: 'string' }
  { name: 'Recipient', type: 'string' }
]

resource table 'Microsoft.OperationalInsights/workspaces/tables@2025-02-01' = {
  parent: workspace
  name: 'SoarTest_CL'
  properties: {
    plan: 'Analytics'
    retentionInDays: 30
    totalRetentionInDays: 30
    schema: {
      name: 'SoarTest_CL'
      description: 'Sentinel SOAR kit dev test incidents. Safe to delete.'
      columns: columns
    }
  }
}

// kind Direct: the DCR has its own ingestion endpoint, so no DCE.
resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-soar-test-incidents'
  location: location
  kind: 'Direct'
  dependsOn: [ table ]
  properties: {
    description: 'Sentinel SOAR kit dev test incidents.'
    streamDeclarations: {
      'Custom-SoarTest_CL': { columns: columns }
    }
    destinations: {
      logAnalytics: [ { name: 'ws', workspaceResourceId: workspace.id } ]
    }
    dataFlows: [
      {
        streams: [ 'Custom-SoarTest_CL' ]
        destinations: [ 'ws' ]
        transformKql: 'source'
        outputStream: 'Custom-SoarTest_CL'
      }
    ]
  }
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, senderPrincipalId, 'soar-test-publisher')
  scope: dcr
  properties: {
    principalId: senderPrincipalId
    principalType: senderPrincipalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
    description: 'Sends SOAR dev test rows.'
  }
}

// One alert and incident per row. ingestion_time() so late rows aren't missed or doubled. Sentinel allows at most
// five entity mappings per rule, so rows with mail or app entities go to a second rule with the same shape.
var ruleQuery = '''
SoarTest_CL
| where ingestion_time() > ago(5m)
| where __FILTER__
| extend Algorithm = case(strlen(FileHash) == 64, "SHA256", strlen(FileHash) == 40, "SHA1", strlen(FileHash) == 32, "MD5", "")
| project TimeGenerated, Title, Severity, UserId, UserName, UserUPNSuffix, HostName, IpAddress, Url, FileHash, Algorithm, AppId, AppName, NetworkMessageId, Recipient
'''

var accountMapping = {
  entityType: 'Account'
  fieldMappings: [
    { identifier: 'AadUserId', columnName: 'UserId' }
    { identifier: 'Name', columnName: 'UserName' }
    { identifier: 'UPNSuffix', columnName: 'UserUPNSuffix' }
  ]
}

var testRules = [
  {
    key: 'soar-dev-test-incidents'
    name: 'SOAR-TEST: dev test incident'
    filter: 'isempty(NetworkMessageId) and isempty(AppId)'
    mappings: [
      accountMapping
      { entityType: 'Host', fieldMappings: [ { identifier: 'HostName', columnName: 'HostName' } ] }
      { entityType: 'IP', fieldMappings: [ { identifier: 'Address', columnName: 'IpAddress' } ] }
      { entityType: 'URL', fieldMappings: [ { identifier: 'Url', columnName: 'Url' } ] }
      {
        entityType: 'FileHash'
        fieldMappings: [
          { identifier: 'Algorithm', columnName: 'Algorithm' }
          { identifier: 'Value', columnName: 'FileHash' }
        ]
      }
    ]
  }
  {
    key: 'soar-dev-test-incidents-mail-app'
    name: 'SOAR-TEST: dev test incident (mail, app)'
    filter: 'isnotempty(NetworkMessageId) or isnotempty(AppId)'
    mappings: [
      accountMapping
      { entityType: 'CloudApplication', fieldMappings: [ { identifier: 'Name', columnName: 'AppName' } ] }
      {
        entityType: 'MailMessage'
        fieldMappings: [
          { identifier: 'NetworkMessageId', columnName: 'NetworkMessageId' }
          { identifier: 'Recipient', columnName: 'Recipient' }
        ]
      }
    ]
  }
]

resource rules 'Microsoft.SecurityInsights/alertRules@2025-09-01' = [for r in testRules: {
  scope: workspace
  name: guid(workspace.id, r.key)
  kind: 'Scheduled'
  dependsOn: [ table ]
  properties: {
    displayName: r.name
    // The tag keeps Defender from putting test alerts on other incidents, or renaming these.
    description: '#DONT_CORR# Dev only. One incident per SoarTest_CL row (scripts/dev/Send-SoarTestIncident.ps1).'
    severity: 'Medium'
    enabled: true
    query: replace(ruleQuery, '__FILTER__', r.filter)
    // First ingestion into a new table took 7 minutes in the dev tenant, so the window is an hour (on
    // TimeGenerated) and the ingestion_time() filter keeps each row to one run.
    queryFrequency: 'PT5M'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    tactics: []
    techniques: []
    // The ingestion_time() window can overlap between runs, so one row could raise two alerts (seen in dev).
    // Each title carries a unique timestamp, so grouping by alert name gives one incident per row.
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'Selected'
        groupByEntities: []
        groupByAlertDetails: [ 'DisplayName' ]
        groupByCustomDetails: []
      }
    }
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    alertDetailsOverride: {
      alertDisplayNameFormat: '{{Title}}'
      alertSeverityColumnName: 'Severity'
    }
    customDetails: {
      AppId: 'AppId'
    }
    entityMappings: r.mappings
  }
}]

// Routing by title tag. Order 1 labels run before the kit's notify (order 2), as the real label rules do.
var labelRoutes = [
  { tag: '[breakglass]', label: 'soar-breakglass' }
  { tag: '[privileged-role]', label: 'soar-privileged-role' }
  { tag: '[respond-oauth-consent]', label: 'soar-oauth-consent' }
]

resource labelRules 'Microsoft.SecurityInsights/automationRules@2025-09-01' = [for r in labelRoutes: {
  scope: workspace
  name: guid(workspace.id, 'soar-dev-label', r.tag)
  properties: {
    displayName: 'SOAR-TEST: label ${r.tag}'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: { propertyName: 'IncidentTitle', operator: 'Contains', propertyValues: [ r.tag ] }
        }
      ]
    }
    actions: [ { order: 1, actionType: 'ModifyProperties', actionConfiguration: { labels: [ { labelName: r.label } ] } } ]
  }
}]

// respond-oauth-consent is reached through the kit's own label condition; respond-ioc through its entity rule.
var playbookRoutes = [ 'respond-user', 'respond-device', 'respond-email', 'respond-inbox-rule' ]

resource playbookRules 'Microsoft.SecurityInsights/automationRules@2025-09-01' = [for (p, i) in playbookRoutes: {
  scope: workspace
  name: guid(workspace.id, 'soar-dev-route', p)
  properties: {
    displayName: 'SOAR-TEST: route [${p}]'
    order: 70 + i
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: { propertyName: 'IncidentTitle', operator: 'Contains', propertyValues: [ '[${p}]' ] }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: '${logicAppId}/workflows/${p}'
          tenantId: tenant().tenantId
        }
      }
    ]
  }
}]

output dcrImmutableId string = dcr.properties.immutableId
output ingestionEndpoint string = dcr.properties.endpoints.logsIngestion
