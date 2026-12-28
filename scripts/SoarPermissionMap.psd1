# Single source of truth for the API app roles the kit's identities need (DESIGN.md 8 and 10.9).
# Read through Get-PermissionMap.ps1; Grant-AppRoles.ps1 and Test-AppRoles.ps1 both use it.
#
# Role names are app role *values*. Their GUIDs are resolved at run time from the resource service principal in the
# client's tenant, never hard-coded. Each name was checked against the Microsoft Learn API reference (Nov 2026);
# see the comments for the calls that need it.
@{
    Resources = @{
        Graph              = @{ AppId = '00000003-0000-0000-c000-000000000000'; DisplayName = 'Microsoft Graph' }
        WindowsDefenderATP = @{ AppId = 'fc780465-2017-40d4-a0c5-307022471b92'; DisplayName = 'WindowsDefenderATP' }
    }

    # Granted to id-soar-responder whatever the config says.
    Always    = @{
        Graph              = @(
            'User.Read.All'                  # users/{id}, transitiveMemberOf; with GroupMember.Read.All covers checkMemberGroups
            'GroupMember.Read.All'           # protected-identity and approver group checks (checkMemberGroups)
            'RoleManagement.Read.Directory'  # roleEligibilitySchedules, and roleTemplateId on directoryRole objects returned
                                             # by transitiveMemberOf (User.Read.All alone returns them with id only)
            'ThreatHunting.Read.All'         # security/runHuntingQuery
        )
        # IOC blocking (DESIGN 6.4) is always on: indicators POST/DELETE.
        WindowsDefenderATP = @('Ti.ReadWrite.All')
    }

    # Keyed by the quickWins.<name> toggles in soar.config.json. Every quick win the kit knows is listed, even with
    # no API roles, so an unknown enabled quick win is reported rather than silently granted nothing.
    QuickWins = @{
        phishing                 = @{
            Graph = @(
                'SecurityAnalyzedMessage.ReadWrite.All'  # security/collaboration/analyzedEmails/remediate
                'User.RevokeSessions.All'                # users/{id}/revokeSignInSessions
                'IdentityRiskyUser.ReadWrite.All'        # identityProtection/riskyUsers/confirmCompromised
            )
        }
        enrichmentComment        = @{
            Graph              = @(
                'IdentityRiskyUser.Read.All'  # satisfied by ReadWrite.All when that's granted
                'IdentityRiskEvent.Read.All'  # identityProtection/riskDetections
            )
            WindowsDefenderATP = @('Machine.Read.All')
        }
        severityNotify           = @{}
        deviceMalware            = @{
            WindowsDefenderATP = @(
                'Machine.Read.All'           # machine lookup and tags (protected-device guard)
                'Machine.Scan'               # runAntiVirusScan
                'Machine.CollectForensics'   # collectInvestigationPackage
                'Machine.Isolate'            # isolate / unisolate
                'Machine.RestrictExecution'  # restrictCodeExecution / unrestrictCodeExecution
                'Ti.ReadWrite.All'           # file hash indicators
            )
        }
        riskySignIn              = @{
            Graph = @(
                'User.RevokeSessions.All'
                'User.EnableDisableAccount.All'    # PATCH users/{id} accountEnabled (with User.Read.All)
                'IdentityRiskyUser.ReadWrite.All'  # confirmCompromised / dismiss
                'IdentityRiskEvent.Read.All'       # identityProtection/riskDetections, on the approval card
            )
        }
        inboxRules               = @{
            Graph = @('MailboxSettings.ReadWrite')  # DELETE users/{id}/mailFolders/inbox/messageRules/{id}
        }
        breakGlassPage           = @{}
        privilegedRoleOutsidePim = @{}
        riskyOAuthConsent        = @{
            Graph = @(
                'DelegatedPermissionGrant.ReadWrite.All'  # DELETE oauth2PermissionGrants/{id} (least privileged)
                'Application.Read.All'                    # app, publisher and permission details on the card
                'User.RevokeSessions.All'                 # revoke sessions paired with grant removal (existing tokens outlive the grant)
            )
        }
        noiseReduction           = @{}
        weeklyReport             = @{}
    }

    # What each action needs, for JSON playbooks: a client that switches on a playbook using quarantine-file needs its role
    # whatever its quick wins say. Every action in playbooks/catalog.json is listed (Get-PermissionMap.Tests.ps1 checks).
    Actions = @{
        'revoke-sessions'        = @{ Graph = @('User.RevokeSessions.All') }
        'disable-user'           = @{ Graph = @('User.EnableDisableAccount.All') }
        'confirm-compromised'    = @{ Graph = @('IdentityRiskyUser.ReadWrite.All') }
        'force-password-change'  = @{ Graph = @('User-PasswordProfile.ReadWrite.All') }
        'delete-inbox-rule'      = @{ Graph = @('MailboxSettings.ReadWrite') }
        'revoke-oauth-grant'     = @{ Graph = @('DelegatedPermissionGrant.ReadWrite.All') }
        'soft-delete-email'      = @{ Graph = @('SecurityAnalyzedMessage.ReadWrite.All') }
        # Machine.Read.All: the protected-device guard looks the machine up before every device action.
        'isolate-device'         = @{ WindowsDefenderATP = @('Machine.Isolate', 'Machine.Read.All') }
        'restrict-app-execution' = @{ WindowsDefenderATP = @('Machine.RestrictExecution', 'Machine.Read.All') }
        'run-av-scan'            = @{ WindowsDefenderATP = @('Machine.Scan', 'Machine.Read.All') }
        'collect-package'        = @{ WindowsDefenderATP = @('Machine.CollectForensics', 'Machine.Read.All') }
        'quarantine-file'        = @{ WindowsDefenderATP = @('Machine.StopAndQuarantine', 'Machine.Read.All') }  # StopAndQuarantineFile
        'block-indicator'        = @{ WindowsDefenderATP = @('Ti.ReadWrite.All') }
        # Sentinel only: covered by the Microsoft Sentinel Responder Azure role.
        'notify-teams'           = @{}
        'add-incident-task'      = @{}
        'tag-incident'           = @{}
        'assign-incident'        = @{}
        'set-incident-severity'  = @{}
        'close-incident'         = @{}
    }

    # What each enrichment source needs beyond Always, for the facts JSON playbooks use.
    Sources = @{
        'users'                = @{ Graph = @('IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All') }
        'devices'              = @{ WindowsDefenderATP = @('Machine.Read.All') }
        'inbox rules'          = @{ Graph = @('MailboxSettings.Read') }
        'oauth grants'         = @{ Graph = @('Application.Read.All') }
        'sign-ins'             = @{}  # ThreatHunting.Read.All
        'files'                = @{}  # ThreatHunting.Read.All
        'email'                = @{}  # ThreatHunting.Read.All
        'threat intel'         = @{}  # Log Analytics Reader (Azure role)
        'related incidents'    = @{}  # Log Analytics Reader (Azure role)
        'protected identities' = @{}  # User.Read.All, GroupMember.Read.All, RoleManagement.Read.Directory
    }

    # Extra roles switched on by a setting, only when the named quick win is also enabled. Setting is a dotted path
    # in soar.config.json; the first path that exists is used.
    Conditional = @(
        @{
            QuickWin = 'phishing'
            Settings = @(
                'quickWinSettings.phishing.forcePasswordChangeWithoutRiskPolicy'
                'phishing.forcePasswordChangeWithoutRiskPolicy'
            )
            # PATCH users/{id} passwordProfile.forceChangePasswordNextSignIn. Microsoft Learn (user-update): for app-only,
            # User-PasswordProfile.ReadWrite.All is the least-privileged permission. Directory roles apply to delegated calls.
            Graph    = @('User-PasswordProfile.ReadWrite.All')
        }
    )

    # A granted value on the right satisfies a required value on the left, so the narrower role isn't also granted.
    Supersedes = @{
        'IdentityRiskyUser.Read.All' = 'IdentityRiskyUser.ReadWrite.All'
        'Machine.Read.All'           = 'Machine.ReadWrite.All'
        'MailboxSettings.Read'       = 'MailboxSettings.ReadWrite'
    }

    # The responder's own app registration and the role its callers need (DESIGN 8, Logic App MI row).
    ResponderApp = @{ InvokeRole = 'Responder.Invoke' }

    # Optional: the per-client deploy identity (gh-deploy-<client>). Application.Read.All lets the pipeline run
    # Test-AppRoles.ps1 (read the responder's grants); Responder.Invoke lets it run the smoke test.
    DeployIdentity = @{
        Graph        = @('Application.Read.All')
        ResponderApp = @('Responder.Invoke')
    }
}
