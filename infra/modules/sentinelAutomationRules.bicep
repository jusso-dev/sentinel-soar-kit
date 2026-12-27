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
//   52  Phishing                respond-email          (phishing; MDO, phishing and malware alerts)
//   53  Known-bad indicator     respond-ioc            (always on; no quick-win key gates it in code)
//   54  Inbox rule              respond-inbox-rule     (inboxRules; MDO or MDCA, inbox rule and forwarding alerts)
//   55  OAuth consent           respond-oauth-consent  (riskyOAuthConsent; the kit's rule, or MDCA app governance)
//   90  JSON playbooks          respond-playbooks      (always on; the responder matches each playbook's own trigger)
// respond-undo has no rule: an analyst runs it by hand from an incident (Run playbook).
// Update trigger (separate queue, runs after all create rules):
//   10  Severity raised to High: assign on-call, tag sev-high, and run notify again. An incident that began as Low, or as
//       Medium in the night, had no card.
//   50 to 90  The respond rules again, when an alert is added. Defender adds alerts to incidents that already exist,
//       and moves them across when it merges two, so running only on new incidents would miss them (5.7).
//       notify isn't repeated for an alert: one card per incident.
//
// No condition here is on IncidentTitle. The Defender portal names incidents itself and renames them. The name of an
// alert doesn't change, but the condition for it (IncidentAlertTitle) is only in preview API versions, so rules match
// on product and the responder checks the names (Soar.Core AlertRouting).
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
//   - PropertyArrayChanged with Alerts/Added: that it fires when Defender merges incidents as well as when it adds
//     one alert, and that the payload's alerts list is the full, new one.
//   - The playbooks must exist before these rules deploy (Sentinel validates them): the pipeline deploys infra
//     with deployAutomationRules=false, zip deploys the workflows, then deploys again with it true.

@minLength(4)
@maxLength(63)
param workspaceName string

@description('Logic App Standard resource ID. Playbooks are its workflows: <id>/workflows/<name>.')
@minLength(1)
param logicAppId string

param quickWins object

@description('Entra object ID of the on-call owner (user or group) for High incidents. Empty: tag only.')
param onCallOwnerObjectId string = ''

@allowed([ 'User', 'Group' ])
param onCallOwnerType string = 'User'

@description('Resource IDs of the kit\'s analytics rules, for the order-1 label rules.')
@minLength(1)
param breakGlassRuleId string
@minLength(1)
param privilegedRoleRuleId string
@minLength(1)
param oauthConsentRuleId string

@description('The kit\'s rules about itself (protected target, runaway, failures). Their incidents are labelled so JSON playbooks skip them.')
@minLength(1)
param auditRuleIds array

@minLength(1)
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
var triageRules = [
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
]

var respondRules = [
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
        prop('IncidentRelatedAnalyticRuleIds', 'Contains', [ oauthConsentRuleId ])
        prop('AlertProductNames', 'Contains', concat(products.appGovernance, products.mdca))
      ])
    ]
    actions: [ playbook(logicAppId, tenant().tenantId, 'respond-oauth-consent') ]
  }
  {
    // Every incident, always on. Which JSON playbooks run is decided by the client's list in Git, which changes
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

var createRules = concat(triageRules, respondRules)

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

// 5.7: the same respond rules when an alert joins an incident. The responder remembers which alerts each playbook has
// had, so it runs only for new ones. No soar-* tag condition here, because an incident the kit has already handled is
// exactly the one to look at again. It can't loop: the kit adds comments, tags and tasks to incidents, never alerts.
resource alertAdded 'Microsoft.SecurityInsights/automationRules@2025-09-01' = [for r in respondRules: {
  scope: workspace
  name: guid(workspace.id, 'soar-automation', 'alert-added', r.name)
  properties: {
    displayName: '${displayPrefix}: ${r.displayName} (alert added)'
    order: r.order
    triggeringLogic: {
      isEnabled: r.enabled
      triggersOn: 'Incidents'
      triggersWhen: 'Updated'
      conditions: concat([
        {
          conditionType: 'PropertyArrayChanged'
          conditionProperties: {
            arrayType: 'Alerts'
            changeType: 'Added'
          }
        }
      ], r.conditions)
    }
    actions: r.actions
  }
}]

// 9.4: a rule on the update trigger must need a change that neither it nor the kit's write-back (comments, tags, tasks)
// makes, or it can loop. "Changed to High" is one: this rule sets a tag and an owner, and notify adds a comment and tags. It has no condition on soar-* tags,
// because an incident the kit has worked on that then turns High is one somebody needs to see.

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
      ]
    }
    actions: concat([ label(1, 'sev-high') ], ownerAction, [ union(playbook(logicAppId, tenant().tenantId, 'notify'), { order: 3 }) ])
  }
}

output ruleIds array = [for (r, i) in createRules: created[i].id]
output alertAddedRuleIds array = [for (r, i) in respondRules: alertAdded[i].id]
