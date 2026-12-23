// Sentinel automation rules (DESIGN.md 5.1, 7, 9.4). Deployed at the Sentinel workspace's resource group.
//
// Order (rules with the same trigger run sequentially; later rules see changes made by earlier ones):
//   1   Labels for the kit's own analytics rules (soar-breakglass, soar-privileged-role, soar-oauth-consent, and
//       soar-audit for the rules about the kit itself), so they're on the incident before any playbook reads it.
//   2   Every new incident runs notify (enrichment comment 7.2, Teams cards 7.3, 7.7, 7.8, noise 7.10).
//   10  High: assign the on-call owner, tag sev-high (7.3).
//   20  Medium: tag sev-medium (7.3). Business-hours logic for the card is in code.
//   50  Compromised user        respond-user           (riskySignIn)
//   51  Compromised device      respond-device         (deviceMalware; MDE, Medium or above)
//   52  Phishing                respond-email          (phishing; MDO)
//   53  Known-bad indicator     respond-ioc            (always on; no quick-win key gates it in code)
//   54  Inbox rule              respond-inbox-rule     (inboxRules; MDO or MDCA)
//   55  OAuth consent           respond-oauth-consent  (riskyOAuthConsent; label or MDCA app governance)
//   90  JSON playbooks          respond-playbooks      (always on; the responder matches each playbook's own trigger)
// respond-undo has no rule: an analyst runs it by hand from an incident (Actions > Run playbook).
// Update trigger (separate queue, runs after all create rules):
//   10  Severity raised to High: assign on-call, tag sev-high. Excludes soar-* tagged incidents (9.4).
//
// A switched-off quick win deploys its rule disabled rather than removing it, so the kill switch (9.3 level 2)
// and re-enabling are one property. 7.1's "known benign" close (DESIGN 5.1 order 1) is not an automation rule:
// noise reduction (7.10) runs in code with its own DryRun period, through notify.
//
// Conditions are deliberately loose; the responder decides in code (5.1).
//
// To verify in the dev tenant:
//   - AlertProductNames values. Both the current product names and the legacy SecurityAlert ProductName values
//     are listed, because which one the automation rule engine compares against isn't documented.
//     The API rejects Equals on AlertProductNames ("Operator 'Equals' cannot be used"; found in the dev tenant,
//     18-11-2026), so these use Contains.
//   - Title matching case sensitivity. Both capitalisations are listed where it matters.
//   - IncidentLabel NotStartsWith semantics on the update rule (any label vs the whole collection).
//   - The playbooks must exist before these rules deploy (Sentinel validates them): the pipeline deploys infra
//     with deployAutomationRules=false, zip deploys the workflows, then deploys again with it true.

param workspaceName string

@description('Logic App Standard resource ID. Playbooks are its workflows: <id>/workflows/<name>.')
param logicAppId string

param quickWins object

@description('Entra object ID of the on-call owner (user or group) for High incidents. Empty: tag only.')
param onCallOwnerObjectId string = ''

@allowed([ 'User', 'Group' ])
param onCallOwnerType string = 'User'

@description('Resource IDs of the kit\'s analytics rules, for the order-1 label rules.')
param breakGlassRuleId string
param privilegedRoleRuleId string
param oauthConsentRuleId string

@description('The kit\'s rules about itself (protected target, runaway, failures). Their incidents are labelled so JSON playbooks skip them.')
param auditRuleIds array

param displayPrefix string = 'SOAR'

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-02-01' existing = {
  name: workspaceName
}

// Missing quick-win keys mean on (schema: "Missing means on").
func qw(quickWins object, key string) bool => quickWins[?key] ?? true

var notifyEnabled = qw(quickWins, 'enrichmentComment') || qw(quickWins, 'severityNotify') || qw(quickWins, 'breakGlassPage') || qw(quickWins, 'privilegedRoleOutsidePim') || qw(quickWins, 'noiseReduction')

var products = {
  mde: [ 'Microsoft Defender for Endpoint', 'Microsoft Defender Advanced Threat Protection' ]
  mdo: [ 'Microsoft Defender for Office 365', 'Office 365 Advanced Threat Protection' ]
  mdca: [ 'Microsoft Defender for Cloud Apps', 'Microsoft Cloud App Security' ]
  mdi: [ 'Microsoft Defender for Identity', 'Azure Advanced Threat Protection' ]
  idp: [ 'Microsoft Entra ID Protection', 'Azure Active Directory Identity Protection' ]
  appGovernance: [ 'App Governance', 'Microsoft Application Protection' ]
}

func prop(name string, operator string, values array) object => {
  conditionType: 'Property'
  conditionProperties: {
    propertyName: name
    operator: operator
    propertyValues: values
  }
}

func anyOf(conditions array) object => {
  conditionType: 'Boolean'
  conditionProperties: {
    operator: 'Or'
    innerConditions: conditions
  }
}

func allOf(conditions array) object => {
  conditionType: 'Boolean'
  conditionProperties: {
    operator: 'And'
    innerConditions: conditions
  }
}

func playbook(logicAppId string, tenantId string, workflow string) object => {
  order: 1
  actionType: 'RunPlaybook'
  actionConfiguration: {
    logicAppResourceId: '${logicAppId}/workflows/${workflow}'
    tenantId: tenantId
  }
}

func label(order int, name string) object => {
  order: order
  actionType: 'ModifyProperties'
  actionConfiguration: {
    labels: [ { labelName: name } ]
  }
}

var ownerAction = empty(onCallOwnerObjectId) ? [] : [
  {
    order: 2
    actionType: 'ModifyProperties'
    actionConfiguration: {
      owner: {
        objectId: onCallOwnerObjectId
        ownerType: onCallOwnerType
      }
    }
  }
]

// Rule definitions. name is a stable seed for the rule's GUID.
var createRules = [
  {
    name: 'label-breakglass'
    displayName: 'Label: break-glass sign-in'
    order: 1
    enabled: qw(quickWins, 'breakGlassPage')
    conditions: [ prop('IncidentRelatedAnalyticRuleIds', 'Contains', [ breakGlassRuleId ]) ]
    actions: [ label(1, 'soar-breakglass') ]
  }
  {
    name: 'label-privileged-role'
    displayName: 'Label: privileged role outside PIM'
    order: 1
    enabled: qw(quickWins, 'privilegedRoleOutsidePim')
    conditions: [ prop('IncidentRelatedAnalyticRuleIds', 'Contains', [ privilegedRoleRuleId ]) ]
    actions: [ label(1, 'soar-privileged-role') ]
  }
  {
    name: 'label-oauth-consent'
    displayName: 'Label: risky OAuth consent'
    order: 1
    enabled: qw(quickWins, 'riskyOAuthConsent')
    conditions: [ prop('IncidentRelatedAnalyticRuleIds', 'Contains', [ oauthConsentRuleId ]) ]
    actions: [ label(1, 'soar-oauth-consent') ]
  }
  {
    // Stops a loop: a JSON playbook refused on a protected account raises an incident with that account on it.
    name: 'label-audit'
    displayName: 'Label: raised by the SOAR kit about itself'
    order: 1
    enabled: true
    conditions: [ prop('IncidentRelatedAnalyticRuleIds', 'Contains', auditRuleIds) ]
    actions: [ label(1, 'soar-audit') ]
  }
  {
    name: 'notify'
    displayName: 'Notify: every new incident'
    order: 2
    enabled: notifyEnabled
    conditions: []
    actions: [ playbook(logicAppId, tenant().tenantId, 'notify') ]
  }
  {
    name: 'triage-high'
    displayName: 'Triage: high severity'
    order: 10
    enabled: qw(quickWins, 'severityNotify')
    conditions: [ prop('IncidentSeverity', 'Equals', [ 'High' ]) ]
    actions: concat([ label(1, 'sev-high') ], ownerAction)
  }
  {
    name: 'triage-medium'
    displayName: 'Triage: medium severity'
    order: 20
    enabled: qw(quickWins, 'severityNotify')
    conditions: [ prop('IncidentSeverity', 'Equals', [ 'Medium' ]) ]
    actions: [ label(1, 'sev-medium') ]
  }
  {
    name: 'respond-user'
    displayName: 'Respond: compromised user'
    order: 50
    enabled: qw(quickWins, 'riskySignIn')
    conditions: [
      prop('AlertProductNames', 'Contains', concat(products.idp, products.mdi, products.mdca))
      prop('AccountAadUserId', 'Contains', [ '-' ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-user') ]
  }
  {
    // No Host-entity condition: there's no "entity exists" operator, and NotEquals '' may match incidents
    // with no host at all. The responder skips incidents without a device.
    name: 'respond-device'
    displayName: 'Respond: compromised device'
    order: 51
    enabled: qw(quickWins, 'deviceMalware')
    conditions: [
      prop('AlertProductNames', 'Contains', products.mde)
      prop('IncidentSeverity', 'Equals', [ 'Medium', 'High' ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-device') ]
  }
  {
    name: 'respond-email'
    displayName: 'Respond: phishing'
    order: 52
    enabled: qw(quickWins, 'phishing')
    conditions: [
      prop('AlertProductNames', 'Contains', products.mdo)
      prop('IncidentTitle', 'Contains', [
        'phish'
        'Phish'
        'malware'
        'Malware'
        'reported by user'
        'malicious URL'
        'Malicious URL'
        'removed after delivery'
        'campaign'
        'Campaign'
      ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-email') ]
  }
  {
    // "Contains an IP, URL or FileHash entity": automation rules have no "entity exists" operator, so this
    // matches any IP (has '.' or ':'), any URL (has '.') and any hash (starts with a hex digit).
    name: 'respond-ioc'
    displayName: 'Respond: known-bad indicator'
    order: 53
    enabled: true
    conditions: [
      anyOf([
        prop('IPAddress', 'Contains', [ '.', ':' ])
        prop('Url', 'Contains', [ '.' ])
        prop('FileHashValue', 'StartsWith', [ '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'A', 'B', 'C', 'D', 'E', 'F' ])
      ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-ioc') ]
  }
  {
    name: 'respond-inbox-rule'
    displayName: 'Respond: suspicious inbox rule or forwarding'
    order: 54
    enabled: qw(quickWins, 'inboxRules')
    conditions: [
      prop('AlertProductNames', 'Contains', concat(products.mdo, products.mdca))
      prop('IncidentTitle', 'Contains', [
        'inbox rule'
        'Inbox rule'
        'inbox manipulation'
        'Inbox manipulation'
        'forwarding'
        'Forwarding'
      ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-inbox-rule') ]
  }
  {
    name: 'respond-oauth-consent'
    displayName: 'Respond: risky OAuth consent'
    order: 55
    enabled: qw(quickWins, 'riskyOAuthConsent')
    conditions: [
      anyOf([
        prop('IncidentLabel', 'Equals', [ 'soar-oauth-consent' ])
        prop('AlertProductNames', 'Contains', products.appGovernance)
        allOf([
          prop('AlertProductNames', 'Contains', products.mdca)
          prop('IncidentTitle', 'Contains', [ 'consent', 'Consent', 'OAuth', 'app governance', 'App governance' ])
        ])
      ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-oauth-consent') ]
  }
  {
    // Every new incident, always on. Which JSON playbooks run is decided by the client's list in Git, which changes
    // without a deployment, so this rule can't depend on it. With none switched on the responder accepts and stops.
    // Last, so tags added by the rules above are there for "tagged" and "notTagged".
    name: 'respond-playbooks'
    displayName: 'Respond: JSON playbooks'
    order: 90
    enabled: true
    conditions: []
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-playbooks') ]
  }
]

resource created 'Microsoft.SecurityInsights/automationRules@2025-09-01' = [for r in createRules: {
  scope: workspace
  name: guid(workspace.id, 'soar-automation', r.name)
  properties: {
    displayName: '${displayPrefix}: ${r.displayName}'
    order: r.order
    triggeringLogic: {
      isEnabled: r.enabled
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: r.conditions
    }
    actions: r.actions
  }
}]

// 9.4: rules on the update trigger never fire on incidents the kit has tagged, so the kit's own write-back
// can't loop. Any update-trigger rule added later must include this condition.
var notSoarTagged = prop('IncidentLabel', 'NotStartsWith', [ 'soar-' ])

resource raisedToHigh 'Microsoft.SecurityInsights/automationRules@2025-09-01' = {
  scope: workspace
  name: guid(workspace.id, 'soar-automation', 'raised-to-high')
  properties: {
    displayName: '${displayPrefix}: Triage: severity raised to high'
    order: 10
    triggeringLogic: {
      isEnabled: qw(quickWins, 'severityNotify')
      triggersOn: 'Incidents'
      triggersWhen: 'Updated'
      conditions: [
        {
          conditionType: 'PropertyChanged'
          conditionProperties: {
            propertyName: 'IncidentSeverity'
            changeType: 'ChangedTo'
            operator: 'Equals'
            propertyValues: [ 'High' ]
          }
        }
        notSoarTagged
      ]
    }
    actions: concat([ label(1, 'sev-high') ], ownerAction)
  }
}

output ruleIds array = [for (r, i) in createRules: created[i].id]
