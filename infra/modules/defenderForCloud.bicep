// Defender for Cloud plans for the SOAR resources (DESIGN.md 10.8).
//
// Defender plans for App Service, Key Vault and Resource Manager are subscription-level pricing settings;
// there's no resource-group scope. Turning them on affects every resource of that type in the subscription,
// so this module is a subscription-scope deployment that main.bicep only calls when enableSubscriptionPlans
// is true (onboarding question 17: existing plans or conflicts). Defender for Storage is enabled per account
// in main.bicep instead, which needs no subscription rights.
//
// To verify (DESIGN.md 19): Defender for App Service coverage of Flex Consumption and Logic App Standard, and
// current prices.

targetScope = 'subscription'

@description('Plans to set to Standard. Names as in Microsoft.Security/pricings.')
@minLength(1)
param plans string[] = [
  'AppServices'
  'KeyVaults'
  'Arm'
]

resource pricing 'Microsoft.Security/pricings@2024-01-01' = [for plan in plans: {
  name: plan
  properties: {
    pricingTier: 'Standard'
  }
}]
