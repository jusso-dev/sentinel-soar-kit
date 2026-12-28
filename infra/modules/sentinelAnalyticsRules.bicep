// Sentinel analytics rules (DESIGN.md 7.7, 7.8, 7.9, 9.5). Deployed at the Sentinel workspace's resource group.
//
// Labels: analytics rules can't label incidents (incidentConfiguration only has createIncident and grouping).
// sentinelAutomationRules.bicep adds soar-breakglass, soar-privileged-role and soar-oauth-consent with order-1
// automation rules keyed on these rule IDs, so the labels are on the incident before any playbook runs.
//
// After the Defender portal move (DESIGN.md 3), Defender XDR's correlation can put an alert on an existing incident, or
// merge incidents, and change the title. That would break these rules: a break-glass sign-in added to an old incident
// pages nobody, and the audit rules' tag would land on a real attack. So every description starts with #DONT_CORR#,
// which keeps the rule's alerts on incidents of their own whatever the tenant's default is
// (https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation). It must be the very first text.

//
// Every query keeps to rows that arrived since its last run (ingestion_time), and looks back further than that on
// TimeGenerated. Sign-in and audit logs can arrive long after the event. A window as long as the interval misses those,
// and a longer one without the ingestion_time filter raises each event twice
// (https://learn.microsoft.com/azure/sentinel/ingestion-delay).

@minLength(4)
@maxLength(63)
param workspaceName string

@description('Prefix for display names, for example "SOAR".')
@minLength(1)
param displayPrefix string = 'SOAR'

@description('Break-glass account UPNs or Entra object IDs (7.7).')
param breakGlassAccounts array

@description('Entra role template IDs that count as privileged (7.8).')
param protectedRoleIds array

param enableBreakGlass bool
param enablePrivilegedRole bool
param enableOAuthConsent bool
param enableAuditAlerts bool

@description('Disables plus isolations, together, in one hour that count as runaway automation (9.5).')
@minValue(1)
@maxValue(1000)
param auditRunawayThreshold int = 5

@description('Delegated scopes treated as high risk for 7.9. Matches Soar.Core OAuthGrantEnrichmentSource.HighRiskScopes; entries ending in "." are prefixes.')
param highRiskScopes array = [
  'Mail.'
  'Files.'
  'Sites.'
  'MailboxSettings.'
  'Contacts.'
  'Calendars.'
  'Notes.'
  'Chat.'
  'ChannelMessage.'
  'Directory.'
  'User.ReadWrite'
  'Group.ReadWrite'
  'Application.ReadWrite'
  'AppRoleAssignment.'
  'RoleManagement.'
  'offline_access'
  'full_access_as_user'
  'EWS.AccessAsUser.All'
  'IMAP.AccessAsUser.All'
  'POP.AccessAsUser.All'
  'SMTP.Send'
  'user_impersonation'
]

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

var uncorrelated = '#DONT_CORR# '

var breakGlassLower = map(breakGlassAccounts, a => toLower(string(a)))

// Rule names must be stable GUIDs so redeployments update rather than duplicate.
var ids = {
  breakGlass: guid(workspace.id, 'soar-rule-breakglass')
  privilegedRole: guid(workspace.id, 'soar-rule-privileged-role')
  oauthConsent: guid(workspace.id, 'soar-rule-oauth-consent')
  auditProtected: guid(workspace.id, 'soar-rule-audit-protected')
  auditRunaway: guid(workspace.id, 'soar-rule-audit-runaway')
  auditFailures: guid(workspace.id, 'soar-rule-audit-failures')
}

var noGrouping = {
  createIncident: true
  groupingConfiguration: {
    enabled: false
    reopenClosedIncident: false
    lookbackDuration: 'PT5H'
    matchingMethod: 'AllEntities'
    groupByEntities: []
    groupByAlertDetails: []
    groupByCustomDetails: []
  }
}

// 7.7: any sign-in by a break-glass account, every 5 minutes (the shortest Scheduled interval). NRT would be
// faster, but the GA Bicep types for alertRules don't include kind NRT yet. Notify only.
resource breakGlass 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.breakGlass
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: break-glass account sign-in'
    description: '${uncorrelated}A break-glass account signed in (DESIGN.md 7.7). Either an emergency or a compromise: page on-call now. The kit takes no action on the account.'
    severity: 'High'
    enabled: enableBreakGlass && !empty(breakGlassAccounts)
    query: replace('''
let accounts = dynamic(__ACCOUNTS__);
// Location (country code) is a string in both tables; LocationDetails isn't the same type in both.
union isfuzzy=true
    (SigninLogs | where ingestion_time() > ago(5m)),
    (AADNonInteractiveUserSignInLogs | where ingestion_time() > ago(5m))
| where tolower(UserPrincipalName) in (accounts) or tolower(UserId) in (accounts)
| extend AccountName = tostring(split(UserPrincipalName, "@")[0]), AccountUPNSuffix = tostring(split(UserPrincipalName, "@")[1])
| project TimeGenerated, UserPrincipalName, UserId, AccountName, AccountUPNSuffix, IPAddress, AppDisplayName, ResultType, ResultDescription, Country = Location, CorrelationId
''', '__ACCOUNTS__', string(breakGlassLower))
    queryFrequency: 'PT5M'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'InitialAccess', 'PrivilegeEscalation' ]
    techniques: [ 'T1078' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    incidentConfiguration: noGrouping
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    entityMappings: [
      {
        entityType: 'Account'
        fieldMappings: [
          { identifier: 'AadUserId', columnName: 'UserId' }
          { identifier: 'Name', columnName: 'AccountName' }
          { identifier: 'UPNSuffix', columnName: 'AccountUPNSuffix' }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [ { identifier: 'Address', columnName: 'IPAddress' } ]
      }
    ]
    customDetails: {
      App: 'AppDisplayName'
      Result: 'ResultType'
      Country: 'Country'
    }
    alertDetailsOverride: {
      alertDisplayNameFormat: 'Break-glass sign-in: {{UserPrincipalName}}'
    }
  }
}

// 7.8: direct (non-PIM) assignment of a privileged directory role. Notify only.
resource privilegedRole 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.privilegedRole
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: privileged role assigned outside PIM'
    description: '${uncorrelated}A privileged Entra role was assigned directly rather than through PIM (DESIGN.md 7.8). Check it was intended. No automatic removal.'
    severity: 'High'
    enabled: enablePrivilegedRole
    query: replace('''
let roles = dynamic(__ROLES__);
AuditLogs
| where ingestion_time() > ago(15m)
| where OperationName == "Add member to role"
| extend InitiatorApp = tostring(InitiatedBy.app.displayName), InitiatorUpn = tostring(InitiatedBy.user.userPrincipalName), InitiatorId = tostring(InitiatedBy.user.id)
| where InitiatorApp != "MS-PIM"
| extend Target = TargetResources[0]
| mv-apply Prop = Target.modifiedProperties on (
    summarize RoleTemplateId = tolower(trim(@'"', tostring(take_anyif(Prop.newValue, tostring(Prop.displayName) == "Role.TemplateId")))),
              RoleName = trim(@'"', tostring(take_anyif(Prop.newValue, tostring(Prop.displayName) == "Role.DisplayName")))
  )
| where RoleTemplateId in (roles)
| extend TargetUpn = tostring(Target.userPrincipalName), TargetId = tostring(Target.id)
| extend TargetName = tostring(split(TargetUpn, "@")[0]), TargetUPNSuffix = tostring(split(TargetUpn, "@")[1])
| extend InitiatorName = tostring(split(InitiatorUpn, "@")[0]), InitiatorUPNSuffix = tostring(split(InitiatorUpn, "@")[1])
| project TimeGenerated, RoleName, RoleTemplateId, TargetUpn, TargetId, TargetName, TargetUPNSuffix, InitiatorUpn, InitiatorId, InitiatorName, InitiatorUPNSuffix, InitiatorApp, CorrelationId
''', '__ROLES__', string(map(protectedRoleIds, r => toLower(string(r)))))
    queryFrequency: 'PT15M'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'PrivilegeEscalation', 'Persistence' ]
    techniques: [ 'T1098' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    incidentConfiguration: noGrouping
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    entityMappings: [
      {
        entityType: 'Account'
        fieldMappings: [
          { identifier: 'AadUserId', columnName: 'TargetId' }
          { identifier: 'Name', columnName: 'TargetName' }
          { identifier: 'UPNSuffix', columnName: 'TargetUPNSuffix' }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          { identifier: 'AadUserId', columnName: 'InitiatorId' }
          { identifier: 'Name', columnName: 'InitiatorName' }
          { identifier: 'UPNSuffix', columnName: 'InitiatorUPNSuffix' }
        ]
      }
    ]
    customDetails: {
      Role: 'RoleName'
      RoleTemplateId: 'RoleTemplateId'
      InitiatedBy: 'InitiatorUpn'
    }
    alertDetailsOverride: {
      alertDisplayNameFormat: '{{RoleName}} assigned outside PIM to {{TargetUpn}}'
    }
  }
}

// 7.9: user or admin consent to an app with high-risk delegated scopes.
// CloudApplication is mapped by Name only: its AppId identifier is the numeric Defender for Cloud Apps ID, not
// the Entra application (client) ID. The Entra app ID is in the custom detail AppId, which SentinelIncidentParser
// falls back to when the entity has no GUID appId.
resource oauthConsent 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.oauthConsent
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: risky OAuth app consent'
    description: '${uncorrelated}Consent was granted to an app with high-risk delegated permissions (DESIGN.md 7.9). The respond-oauth-consent playbook proposes revoking the grant on approval.'
    severity: 'Medium'
    enabled: enableOAuthConsent
    query: replace('''
let scopes = dynamic(__SCOPES__);
AuditLogs
| where ingestion_time() > ago(15m)
| where OperationName == "Consent to application"
| where Result =~ "success"
| extend Target = TargetResources[0]
| extend AppName = tostring(Target.displayName), ServicePrincipalId = tostring(Target.id)
| mv-apply Prop = Target.modifiedProperties on (
    summarize Permissions = tostring(take_anyif(Prop.newValue, tostring(Prop.displayName) == "ConsentAction.Permissions")),
              IsAdminConsent = tostring(take_anyif(Prop.newValue, tostring(Prop.displayName) == "ConsentContext.IsAdminConsent"))
  )
| mv-apply Detail = AdditionalDetails on (
    summarize AppId = tostring(take_anyif(Detail.value, tostring(Detail.key) == "AppId"))
  )
| extend CandidateScopes = scopes
| mv-apply Scope = CandidateScopes to typeof(string) on (
    where Permissions contains Scope
    | summarize MatchedScopes = make_set(Scope)
  )
| where array_length(MatchedScopes) > 0
| extend UserUpn = tostring(InitiatedBy.user.userPrincipalName), UserId = tostring(InitiatedBy.user.id)
| extend UserName = tostring(split(UserUpn, "@")[0]), UserUPNSuffix = tostring(split(UserUpn, "@")[1])
| project TimeGenerated, AppName, AppId, ServicePrincipalId, MatchedScopes = strcat_array(MatchedScopes, ", "), IsAdminConsent, UserUpn, UserId, UserName, UserUPNSuffix, CorrelationId
''', '__SCOPES__', string(highRiskScopes))
    queryFrequency: 'PT15M'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'CredentialAccess', 'Persistence' ]
    techniques: [ 'T1528' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    incidentConfiguration: noGrouping
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    entityMappings: [
      {
        entityType: 'CloudApplication'
        fieldMappings: [ { identifier: 'Name', columnName: 'AppName' } ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          { identifier: 'AadUserId', columnName: 'UserId' }
          { identifier: 'Name', columnName: 'UserName' }
          { identifier: 'UPNSuffix', columnName: 'UserUPNSuffix' }
        ]
      }
    ]
    customDetails: {
      AppId: 'AppId'
      ServicePrincipalId: 'ServicePrincipalId'
      Scopes: 'MatchedScopes'
      AdminConsent: 'IsAdminConsent'
    }
    alertDetailsOverride: {
      alertDisplayNameFormat: 'Risky OAuth consent: {{AppName}} by {{UserUpn}}'
    }
  }
}

// 9.5 audit alerts on SoarAudit_CL. The table must exist first (main.bicep orders this after auditTable).
// Target is a UPN for user actions and a machine ID or indicator otherwise; only UPNs map to an Account.

var auditAccountMapping = [
  {
    entityType: 'Account'
    fieldMappings: [
      { identifier: 'Name', columnName: 'TargetName' }
      { identifier: 'UPNSuffix', columnName: 'TargetUPNSuffix' }
    ]
  }
]

resource auditProtected 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.auditProtected
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: automation attempted an action on a protected target'
    description: '${uncorrelated}The responder refused an action because the target is protected (DESIGN.md 9.2, 9.5). Should be zero: find out why automation picked a break-glass, admin or protected device.'
    severity: 'High'
    enabled: enableAuditAlerts
    query: '''
SoarAudit_CL
| where ingestion_time() > ago(15m)
| where ErrorCode == "protected"
| extend TargetUpn = iff(Target contains "@", Target, "")
| extend TargetName = tostring(split(TargetUpn, "@")[0]), TargetUPNSuffix = tostring(split(TargetUpn, "@")[1])
| project TimeGenerated, IncidentId, Playbook, Action, Target, Mode, Decision, Result, CorrelationId, TargetUpn, TargetName, TargetUPNSuffix
'''
    queryFrequency: 'PT15M'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'Impact' ]
    techniques: []
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    incidentConfiguration: noGrouping
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    entityMappings: auditAccountMapping
    customDetails: {
      Action: 'Action'
      Playbook: 'Playbook'
      SourceIncident: 'IncidentId'
      CorrelationId: 'CorrelationId'
    }
  }
}

resource auditRunaway 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.auditRunaway
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: runaway automation (disables or isolations)'
    description: '${uncorrelated}More than ${auditRunawayThreshold} account disables and device isolations, together, in an hour (DESIGN.md 9.5). Consider the kill switch (9.3).'
    severity: 'High'
    enabled: enableAuditAlerts
    query: replace('''
// The last hour, looked at every 15 minutes: separate one-hour blocks would split a burst in two, and see it up to an hour late.
SoarAudit_CL
| extend Arrived = ingestion_time()
| where Arrived > ago(1h)
| where Action in ("disable-user", "isolate-device")
| where Result in ("Succeeded", "DryRun")
| summarize Count = count(), LastArrived = max(Arrived), Actions = make_set(Action), Targets = make_set(Target, 50) by Mode
// Only when there's something new since the last look, or one burst would be raised four times.
| where Count > __THRESHOLD__ and LastArrived > ago(15m)
| project TimeGenerated = LastArrived, Mode, Count, ActionList = strcat_array(Actions, ", "), TargetList = strcat_array(Targets, ", ")
''', '__THRESHOLD__', string(auditRunawayThreshold))
    queryFrequency: 'PT15M'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'Impact' ]
    techniques: []
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    // While it goes on, each look adds an alert to the one incident.
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'Selected'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: [ 'Mode' ]
      }
    }
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    // No entity mapping: the alert is about volume. Targets are in the custom details.
    customDetails: {
      Actions: 'ActionList'
      Mode: 'Mode'
      Count: 'Count'
      Targets: 'TargetList'
    }
  }
}

resource auditFailures 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  scope: workspace
  name: ids.auditFailures
  kind: 'Scheduled'
  properties: {
    displayName: '${displayPrefix}: automated action failed'
    description: '${uncorrelated}One or more SOAR actions failed in the last hour (DESIGN.md 9.5). Trace the CorrelationId in Application Insights.'
    severity: 'Medium'
    enabled: enableAuditAlerts
    query: '''
SoarAudit_CL
| where ingestion_time() > ago(1h)
| where Result == "Failed"
| extend TargetUpn = iff(Target contains "@", Target, "")
| extend TargetName = tostring(split(TargetUpn, "@")[0]), TargetUPNSuffix = tostring(split(TargetUpn, "@")[1])
| project TimeGenerated, IncidentId, Playbook, Action, Target, Mode, ErrorCode, CorrelationId, TargetUpn, TargetName, TargetUPNSuffix
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'PT4H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'Impact' ]
    techniques: []
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    incidentConfiguration: {
      createIncident: true
      // Group failures within the hour into one incident per action, so a dependency outage is one incident.
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT1H'
        matchingMethod: 'Selected'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: [ 'Action' ]
      }
    }
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }
    entityMappings: auditAccountMapping
    customDetails: {
      Action: 'Action'
      ErrorCode: 'ErrorCode'
      SourceIncident: 'IncidentId'
      CorrelationId: 'CorrelationId'
    }
  }
}

output breakGlassRuleId string = breakGlass.id
output privilegedRoleRuleId string = privilegedRole.id
output oauthConsentRuleId string = oauthConsent.id
output auditRuleIds array = [ auditProtected.id, auditRunaway.id, auditFailures.id ]
