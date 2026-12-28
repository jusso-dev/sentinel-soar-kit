// Azure Monitor alerts (DESIGN.md 15) to the MSP on-call action group:
//   1. Logic App run failures (any).
//   2. Function exceptions above a threshold.
//   3. Zero responder invocations in 4 hours while incidents exist (broken wiring).
//   4. A JSON playbook the responder can't run, or a bundle it can't read.
// Approval timeouts aren't alerted here: the orchestration comments on the incident and pages on-call itself.
//
// 1 and 2 are metric alerts, so they work with the telemetry workspace and App Insights query access set to
// private only. 3 and 4 are log search alerts on the client's Sentinel workspace (whose query access stays public),
// reading the Function app's diagnostic logs that diagnostics.bicep sends there.

@minLength(1)
param location string
@minLength(1)
param namePrefix string
@minLength(2)
@maxLength(60)
param functionAppName string
@minLength(1)
param logicAppId string
@minLength(1)
param appInsightsId string

@description('Client Sentinel workspace resource ID (holds SecurityIncident and the Function app diagnostic logs).')
@minLength(1)
param sentinelWorkspaceResourceId string

@description('Email receivers for the action group. Empty means alerts fire with no receiver (wire up later in the portal or here).')
param alertEmailAddresses array = []

@description('False for an environment Sentinel sends nothing to: no invocations is then what it should have.')
param handlesIncidents bool = true

@description('Exceptions in one hour that count as "above a threshold".')
@minValue(1)
@maxValue(10000)
param exceptionThreshold int = 5

param tags object = {}

resource actionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'ag-${namePrefix}-oncall'
  location: 'global'
  tags: tags
  properties: {
    groupShortName: 'soaroncall'
    enabled: true
    emailReceivers: [for (email, i) in alertEmailAddresses: {
      name: 'oncall-${i}'
      emailAddress: email
      useCommonAlertSchema: true
    }]
  }
}

resource logicFailures 'Microsoft.Insights/metricAlerts@2018-03-01' = {
  name: 'alert-${namePrefix}-logic-run-failures'
  location: 'global'
  tags: tags
  properties: {
    description: 'A SOAR Logic App workflow run failed (DESIGN.md 15). Check the run history of the named workflow.'
    severity: 1
    enabled: true
    scopes: [ logicAppId ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT5M'
    autoMitigate: true
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          criterionType: 'StaticThresholdCriterion'
          name: 'failed-runs'
          metricNamespace: 'Microsoft.Web/sites'
          metricName: 'WorkflowRunsCompleted'
          dimensions: [
            { name: 'workflowName', operator: 'Include', values: [ '*' ] }
            { name: 'status', operator: 'Include', values: [ 'Failed' ] }
          ]
          operator: 'GreaterThan'
          threshold: 0
          timeAggregation: 'Total'
        }
      ]
    }
    actions: [ { actionGroupId: actionGroup.id } ]
  }
}

resource functionExceptions 'Microsoft.Insights/metricAlerts@2018-03-01' = {
  name: 'alert-${namePrefix}-function-exceptions'
  location: 'global'
  tags: tags
  properties: {
    description: 'The SOAR responder logged more than ${exceptionThreshold} exceptions in an hour (DESIGN.md 15).'
    severity: 2
    enabled: true
    scopes: [ appInsightsId ]
    evaluationFrequency: 'PT15M'
    windowSize: 'PT1H'
    autoMitigate: true
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          criterionType: 'StaticThresholdCriterion'
          name: 'exceptions'
          metricNamespace: 'microsoft.insights/components'
          metricName: 'exceptions/count'
          operator: 'GreaterThan'
          threshold: exceptionThreshold
          timeAggregation: 'Count'
        }
      ]
    }
    actions: [ { actionGroupId: actionGroup.id } ]
  }
}

// Fires when incidents were created in the last 4 hours but the responder's incident trigger never ran. It used to take a
// whole day without a call, so a break at noon was found at noon the next day. The last half hour doesn't count: those
// incidents, or the log of their calls, may still be on the way.
// Every new incident runs the notify playbook (automation rule order 2), so this means broken wiring.
// To verify: Flex Consumption emits FunctionAppLogs with AppName and FunctionName.
resource zeroInvocations 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: 'alert-${namePrefix}-zero-invocations'
  location: location
  tags: tags
  properties: {
    displayName: 'SOAR responder: no invocations in 4h while incidents exist'
    description: 'Incidents were created but the responder received none (DESIGN.md 15). Check automation rules, Logic App runs, the Sentinel connection and the Function app.'
    severity: 1
    enabled: handlesIncidents
    scopes: [ sentinelWorkspaceResourceId ]
    evaluationFrequency: 'PT1H'
    windowSize: 'PT4H'
    autoMitigate: false
    criteria: {
      allOf: [
        {
          query: replace('''
let incidents = toscalar(SecurityIncident | where CreatedTime between (ago(4h) .. ago(30m)) | summarize dcount(IncidentName));
// The empty datatable keeps the query valid before FunctionAppLogs exists (first deployment).
let invocations = toscalar(union isfuzzy=true (datatable(TimeGenerated: datetime, AppName: string, FunctionName: string)[]), FunctionAppLogs
    | where TimeGenerated > ago(4h)
    | where AppName =~ "__APP_NAME__"
    | where FunctionName == "IncidentHttpTrigger"
    | count);
print Incidents = incidents, Invocations = invocations, App = "__APP_NAME__"
| where Incidents > 0 and Invocations == 0
''', '__APP_NAME__', functionAppName)
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
        }
      ]
    }
    actions: { actionGroups: [ actionGroup.id ] }
  }
}

// A playbook that passed review but that this client's release can't run (for example it uses a newer action). The
// others keep running, so without this nobody would notice the missing one. The text is logged by BlobPlaybookSource.
// To verify: isolated worker logs reach FunctionAppLogs with this text in Message.
resource playbookRejected 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: 'alert-${namePrefix}-playbook-rejected'
  location: location
  tags: tags
  properties: {
    displayName: 'SOAR responder: a JSON playbook was rejected'
    description: 'The responder can\'t run one of this client\'s JSON playbooks, usually because it needs a newer release of the kit. Update the client, or switch the playbook off (docs/gitops.md).'
    severity: 2
    enabled: true
    scopes: [ sentinelWorkspaceResourceId ]
    evaluationFrequency: 'PT1H'
    windowSize: 'PT1H'
    autoMitigate: false
    criteria: {
      allOf: [
        {
          query: replace('''
union isfuzzy=true (datatable(TimeGenerated: datetime, AppName: string, Message: string)[]), FunctionAppLogs
| where AppName =~ "__APP_NAME__"
| where Message has "JSON playbook rejected" or Message has "Keeping the playbooks from commit" or Message has "No JSON playbooks available"
''', '__APP_NAME__', functionAppName)
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
        }
      ]
    }
    actions: { actionGroups: [ actionGroup.id ] }
  }
}

// The pipeline never removes a lock, so this is always a person (DESIGN.md 10.8). Unlike role, network and Easy Auth
// changes, which every deployment also makes, it can't cry wolf.
resource lockRemoved 'Microsoft.Insights/activityLogAlerts@2020-10-01' = {
  name: 'alert-${namePrefix}-lock-removed'
  location: 'global'
  tags: tags
  properties: {
    description: 'Someone removed a resource lock in the SOAR resource group (DESIGN.md 10.8). Find out who and why, and put it back.'
    enabled: true
    scopes: [ resourceGroup().id ]
    condition: {
      allOf: [
        { field: 'category', equals: 'Administrative' }
        { field: 'operationName', equals: 'Microsoft.Authorization/locks/delete' }
        { field: 'status', equals: 'Succeeded' }
      ]
    }
    actions: { actionGroups: [ { actionGroupId: actionGroup.id } ] }
  }
}

output actionGroupId string = actionGroup.id
