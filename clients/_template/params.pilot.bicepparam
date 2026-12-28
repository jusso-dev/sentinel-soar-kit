// Pilot parameters for one client (same resource group as prod, pilot scope in soar.config.json) (DESIGN.md 12).
// Nothing to edit here: every client value comes from soar.config.json (its "deployment" block). See
// docs/deployment.md section 2.
//
// This file must never hold a secret: runnerRegistrationToken is passed on the command line by the deploy job, and
// soarAppSettings is generated at deploy time by scripts/ConvertTo-AppSettings.ps1 and passed the same way.

using '../../infra/main.bicep'

var config = loadJsonContent('soar.config.json')
// Optional keys: loadJsonContent types the object from this file's contents, so read optional keys through any()
// to keep the file valid for client configs that leave them out.
var network = any(config.network)
var deployment = any(config.deployment)

param clientName = config.client
param environment = 'pilot'
param location = deployment.?location ?? 'australiaeast'

param tier = config.network.tier
param addressSpace = config.network.addressSpace
param quickWins = any(config).?quickWins ?? {}
param centralPrivateDnsResourceGroupId = network.?centralPrivateDnsResourceGroupId ?? ''
param egressAllowlistAdditions = network.?egressAllowlistAdditions ?? []

// Client-specific values: all from the "deployment" block of soar.config.json. Don't set them here.
param sentinelWorkspaceResourceId = deployment.sentinelWorkspaceResourceId
param responderAppClientId = deployment.responderAppClientId
param responderAppIdUri = empty(deployment.?responderAppIdUri ?? '') ? 'api://soar-responder-${config.client}' : deployment.responderAppIdUri
param teamsTeamId = deployment.teamsTeamId
param teamsChannelId = deployment.teamsChannelId
param priorityChannelId = deployment.?priorityChannelId ?? ''
param onCallOwnerObjectId = deployment.?onCallOwnerObjectId ?? ''
param breakGlassAccounts = deployment.?breakGlassAccounts ?? []
param deployPrincipalObjectId = deployment.?deployPrincipalObjectId ?? ''
param deployVaultWriterRoleId = deployment.?deployVaultWriterRoleId ?? ''
param sentinelAutomationPrincipalObjectId = deployment.?sentinelAutomationPrincipalObjectId ?? ''
param alertEmailAddresses = deployment.?alertEmailAddresses ?? []
// Pilot and prod read the same Sentinel workspace, so only one of them may have the rules that run playbooks.
param handlesIncidents = (deployment.?incidentsHandledBy ?? 'pilot') == 'pilot'

// Set by the deploy job: --parameters gitSha=$GITHUB_SHA soarAppSettings=@settings.json
param gitSha = 'unknown'
param soarAppSettings = {}

// Runner (10.7): true for one deployment only, with a fresh registration token on the command line, then false
// again (Azure rejects customData changes on an existing VM).
param deployRunner = false
param runnerSshPublicKey = ''
param runnerRepoUrl = ''
param runnerRegistrationToken = ''

// Second pass only, after the workflows are zip deployed (see main.bicep header).
param deployAutomationRules = true

// The deploy job sets this to true for a new environment only. True anywhere else resets the real workflow URLs, and
// approvals stop.
param seedWorkflowUrlSecrets = false
