// Azure Lighthouse offer (DESIGN.md 13.3), the same for every client. A client admin deploys it once into the
// client subscription; it delegates the SOAR resource group to the MSP tenant.
//
//   az deployment sub create -l <region> -f infra/lighthouse/delegation.bicep -p ...   (run by the client admin)
//
// Authorisations (13.3):
//   - engineers: Microsoft Sentinel Contributor and Logic App Contributor, eligible through PIM (10.9).
//   - wider staff: Reader, permanent.
//   - deploy group: Contributor, eligible.
//   - deploy group: User Access Administrator, limited to assigning Microsoft Sentinel Responder and Microsoft
//     Sentinel Automation Contributor to managed identities (Lighthouse only allows UAA in this form).
//   - deploy group: Managed Services Registration assignment Delete Role, so the MSP can remove its own access.
// Owner can't be delegated through Lighthouse.
//
// Eligible authorisations need Microsoft Entra ID Governance (or P2) in the MSP tenant. If it isn't licensed,
// set useEligible=false and the eligible entries become permanent authorisations (not recommended).

targetScope = 'subscription'

@description('MSP (managing) tenant ID.')
@minLength(36)
@maxLength(36)
param managedByTenantId string

@description('SOAR resource group in the client subscription, for example rg-soar-prod.')
@minLength(1)
@maxLength(90)
param resourceGroupName string

@description('Entra group object IDs in the MSP tenant.')
@minLength(36)
@maxLength(36)
param engineersGroupId string
@minLength(36)
@maxLength(36)
param readersGroupId string
@minLength(36)
@maxLength(36)
param deployGroupId string

@description('Approver group in the MSP tenant for eligible activations. Empty means no approval step, just MFA and justification.')
param approversGroupId string = ''

@description('Use PIM-eligible authorisations for engineer and deploy roles.')
param useEligible bool = true

@description('Maximum activation duration for eligible roles (ISO 8601). Azure Lighthouse allows PT30M to PT8H.')
@allowed([ 'PT30M', 'PT1H', 'PT2H', 'PT3H', 'PT4H', 'PT5H', 'PT6H', 'PT7H', 'PT8H' ])
param maxActivationDuration string = 'PT8H'

@minLength(1)
@maxLength(64)
param offerName string = 'Sentinel SOAR kit'
param offerDescription string = 'MSP operation of the client SOAR deployment (Sentinel automation, Logic Apps, responder Function app).'

var roles = {
  reader: 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
  contributor: 'b24988ac-6180-42a0-ab88-20f7382dd24c'
  userAccessAdministrator: '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
  sentinelContributor: 'ab8e14d6-4a74-4a29-9ba8-549422addade'
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
  sentinelAutomationContributor: 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'
  logicAppContributor: '87a39d53-fc1b-424a-814c-f7e04687dc9e'
  registrationDelete: '91c1777a-f3dc-4fae-b103-61d183457e46'
}

var permanent = [
  {
    principalId: readersGroupId
    principalIdDisplayName: 'MSP SOAR readers'
    roleDefinitionId: roles.reader
  }
  {
    principalId: deployGroupId
    principalIdDisplayName: 'MSP SOAR deploy (remove delegation)'
    roleDefinitionId: roles.registrationDelete
  }
  {
    principalId: deployGroupId
    principalIdDisplayName: 'MSP SOAR deploy (assign playbook roles to managed identities)'
    roleDefinitionId: roles.userAccessAdministrator
    delegatedRoleDefinitionIds: [
      roles.sentinelResponder
      roles.sentinelAutomationContributor
    ]
  }
]

var elevated = [
  {
    principalId: engineersGroupId
    principalIdDisplayName: 'MSP SOAR engineers'
    roleDefinitionId: roles.sentinelContributor
  }
  {
    principalId: engineersGroupId
    principalIdDisplayName: 'MSP SOAR engineers'
    roleDefinitionId: roles.logicAppContributor
  }
  {
    principalId: deployGroupId
    principalIdDisplayName: 'MSP SOAR deploy'
    roleDefinitionId: roles.contributor
  }
]

// Eligible authorisations still need a permanent entry with the lowest role; Reader for the same groups.
var eligibleBaseline = [
  {
    principalId: engineersGroupId
    principalIdDisplayName: 'MSP SOAR engineers (baseline)'
    roleDefinitionId: roles.reader
  }
  {
    principalId: deployGroupId
    principalIdDisplayName: 'MSP SOAR deploy (baseline)'
    roleDefinitionId: roles.reader
  }
]

var approvalPolicy = empty(approversGroupId) ? {
  multiFactorAuthProvider: 'Azure'
  maximumActivationDuration: maxActivationDuration
} : {
  multiFactorAuthProvider: 'Azure'
  maximumActivationDuration: maxActivationDuration
  managedByTenantApprovers: [
    {
      principalId: approversGroupId
      principalIdDisplayName: 'MSP SOAR approvers'
    }
  ]
}

var eligibleAuthorizations = [for e in elevated: {
  principalId: e.principalId
  principalIdDisplayName: e.principalIdDisplayName
  roleDefinitionId: e.roleDefinitionId
  justInTimeAccessPolicy: approvalPolicy
}]

resource definition 'Microsoft.ManagedServices/registrationDefinitions@2022-10-01' = {
  name: guid(managedByTenantId, offerName, resourceGroupName)
  properties: {
    registrationDefinitionName: offerName
    description: offerDescription
    managedByTenantId: managedByTenantId
    authorizations: useEligible ? concat(permanent, eligibleBaseline) : concat(permanent, elevated)
    eligibleAuthorizations: useEligible ? eligibleAuthorizations : []
  }
}

module assignment 'delegationAssignment.bicep' = {
  name: 'soar-lighthouse-assignment'
  scope: resourceGroup(resourceGroupName)
  params: {
    registrationDefinitionId: definition.id
  }
}

output registrationDefinitionId string = definition.id
