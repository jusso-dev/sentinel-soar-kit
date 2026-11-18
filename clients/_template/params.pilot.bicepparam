// Pilot parameters for one client (same resource group as prod, pilot scope in soar.config.json) (DESIGN.md 12). Copy clients/_template/ to clients/<client>/ and fill in
// every REPLACE value. params.pilot.bicepparam is the same with environment = 'pilot'.
//
// Values marked REPLACE come from onboarding (DESIGN.md 18). IDs aren't secrets (DESIGN.md 12), but this file
// must never hold a secret: runnerRegistrationToken is passed on the command line by the deploy job, and
// soarAppSettings is generated at deploy time by scripts/ConvertTo-AppSettings.ps1 and passed the same way.

using '../../infra/main.bicep'

var config = loadJsonContent('soar.config.json')

param clientName = config.client
param environment = 'pilot'
param location = 'australiaeast'

param tier = config.network.tier
param addressSpace = config.network.addressSpace
param quickWins = config.quickWins
// Optional keys: loadJsonContent types the object from this template's contents, which lack them, so read
// through any() to keep the file valid for client configs that do set them.
var network = any(config.network)
param centralPrivateDnsResourceGroupId = network.?centralPrivateDnsResourceGroupId ?? ''
param egressAllowlistAdditions = network.?egressAllowlistAdditions ?? []

// REPLACE: the client's Sentinel workspace.
param sentinelWorkspaceResourceId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel'

// REPLACE: from the responder app registration the client admin's script creates.
param responderAppClientId = '00000000-0000-0000-0000-000000000000'
param responderAppIdUri = 'api://soar-responder-${config.client}'

// REPLACE: SOC team and channels (onboarding question 4).
param teamsTeamId = '00000000-0000-0000-0000-000000000000'
param teamsChannelId = '19:replace-me@thread.tacv2'
param priorityChannelId = ''

// REPLACE: on-call owner for High incidents (7.3), break-glass accounts (7.7).
param onCallOwnerObjectId = ''
param breakGlassAccounts = [
  'breakglass01@contoso.example'
]

// REPLACE: object ID of the gh-deploy-<client> service principal.
param deployPrincipalObjectId = ''

// Set by the deploy job: --parameters gitSha=$GITHUB_SHA soarAppSettings=@settings.json
param gitSha = 'unknown'
param soarAppSettings = {}

// Runner (10.7): true for one deployment only, with a fresh registration token on the command line, then false
// again (Azure rejects customData changes on an existing VM).
param deployRunner = false
param runnerSshPublicKey = ''
param runnerRegistrationToken = ''

// MSP on-call alerts (DESIGN.md 15).
param alertEmailAddresses = []

// Second pass only, after the workflows are zip deployed (see main.bicep header).
param deployAutomationRules = true

// Placeholder workflow URL secrets for a new environment. The deploy job overrides this with false once the
// workflows exist, so a redeploy keeps the real URLs.
param seedWorkflowUrlSecrets = true

// REPLACE: output of infra/onboarding/secretWriterRole.bicep (set-only Key Vault role for the deploy identity).
param deployVaultWriterRoleId = ''
