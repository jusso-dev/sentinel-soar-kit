# Dev tenant testing (no Defender licences)

How the kit is tested end to end in a tenant without Defender or Entra P2 licences, using real Sentinel incidents the kit raises itself. **Dev only, never for clients.** Copy `clients/_template` to `clients/dev` locally (it is git-ignored so tenant IDs stay out of the repository).

## What this proves, and what it doesn't

| Proven | Not proven (needs licences or a client tenant) |
|---|---|
| Sentinel incident → automation rule → Logic App → responder (Easy Auth, caller check) | Defender product names on real Defender incidents |
| Durable orchestration, decision engine, guards, audit rows in `SoarAudit_CL` | Device actions against a real onboarded device (Defender for Endpoint) |
| Teams approval card round trip and the post-card workflow | Phishing copy search and remediation (Defender for Office 365 P2) |
| Incident comments, tags, close; Key Vault references; managed identity roles | Identity Protection risk and confirm-compromised (Entra ID P2) |
| Revoke sessions, disable user, inbox rules, OAuth grant revoke (Graph, no licence) | Advanced Hunting enrichment (needs Defender data) |
| Analytics rules for break-glass, role outside PIM, OAuth consent (Entra logs) | |

## How test incidents work

`infra/dev/testIncidents.bicep` adds, on the dev Sentinel workspace:

- the `SoarTest_CL` table and a DCR (`dcr-soar-test-incidents`) you can post rows to;
- two scheduled analytics rules, `SOAR-TEST: dev test incident` and `... (mail, app)`, that turn each row into one alert and one incident, with the row's title, severity and entities. Two rules because Sentinel allows at most five entity mappings per rule;
- dev automation rules that route by a tag in the title (`[respond-user]`, `[respond-device]`, `[respond-email]`, `[respond-inbox-rule]`), and label rules for `[breakglass]`, `[privileged-role]` and `[respond-oauth-consent]`.

Title routing is needed because these incidents report the product "Microsoft Sentinel", which the kit's product-based rules ignore by design. It's safe only here: the test rules are kept out of Defender's correlation (`#DONT_CORR#`), so nothing renames these incidents. The kit's own rules never use titles. `respond-ioc` fires from the kit's own entity rule, and `notify` runs on every incident.

## Raise a test incident

```powershell
$e = '<ingestionEndpoint output>'; $d = '<dcrImmutableId output>'
./scripts/dev/Send-SoarTestIncident.ps1 -Scenario user -UserUpn soar-test-victim@contoso.onmicrosoft.com -IngestionEndpoint $e -DcrImmutableId $d
```

Scenarios: `user`, `device`, `ioc`, `email`, `inbox-rule`, `oauth-consent`, `breakglass`, `privileged-role`, `notify-high`, `benign`. The script refuses any user that isn't `soar-test-*`. The incident appears in about five minutes (the rule runs every five).

## Safety in the dev deployment

- Every real user is in `SOAR-Protected-Identities`, and `*@contoso.example` is a protected UPN pattern. Test users are `soar-test-*@contoso.onmicrosoft.com`, unlicensed, with random passwords nobody holds.
- Mode starts at `DryRun`. Move to `ApprovalOnly`, then `Enforce`, only for the test users.
- Licence flags in your local `clients/dev/soar.config.json` are all off, so P2-only steps are skipped with a note.

## Deploy and tear down

Deployed from a workstation, mirroring `deploy-client.yml`: Bicep pass 1 (`deployAutomationRules=false`, and `seedWorkflowUrlSecrets=true` on the very first one only), publish the Function and zip deploy the workflows, pass 2, store the callback URLs in Key Vault, refresh the Key Vault references and restart, then `Grant-AppRoles.ps1` and `Test-AppRoles.ps1`. Then deploy `infra/dev/testIncidents.bicep` to the Sentinel workspace's resource group.

Cost while deployed is a few US dollars a day, mostly the Logic App WS1 plan. Locks are off in dev, so teardown is:

```sh
az group delete -n rg-soar-dev --subscription <sub> --yes
az group delete -n rg-soar-dev-sentinel --subscription <sub> --yes
```

Then delete the Entra objects: app `soar-responder-dev`, groups `SOAR-Protected-Identities` and `SOAR-Approvers`, users `soar-test-*`, and the Teams channel "SOAR dev testing". Key Vault is soft-deleted; purge it if you redeploy with the same name.

## Found in the dev tenant

| Finding | Fix |
|---|---|
| Automation rules: `Operator 'Equals' cannot be used on property 'AlertProductNames'` | Rules use `Contains` |
| Policy exemptions referenced a skipped assignment (`assigned[-1]`) on tier `none` | Exemptions use the assignment's resource ID |
| Logic App system identity client ID read raced the new site on first deploy | Passed on retry; watch on first deploys |
| `environment` didn't allow `dev`; Defender for Storage couldn't be turned off | `dev` allowed; `enableDefenderForStorage` parameter |
| `config-zip` for the Function waits on the site warm-up for over 10 minutes after the package is accepted | The pipeline now uses the Flex Consumption publish API (`/api/publish?type=zip`), which returns 202 and is live in about 5 seconds |
| Logic App Request triggers record no body for chunked requests, so Teams cards failed (`MissingOrInvalidBotMessageRequest`) | Workflow clients send `Content-Length` |
| The Sentinel test rule had 7 entity mappings; the maximum is 5 | Split into two rules |
| First ingestion into a new custom table took about 7 minutes | Test rule window `PT1H` with an `ingestion_time()` filter |
| Graph `roleEligibilitySchedules` returns 400 `AadPremiumLicenseRequired` without Entra ID P2 | Role lookup falls back to active roles |
| KQL `title` is a keyword and failed as a `let` name | Renamed, plus a test that no `let` name is a keyword |
| Log Analytics returns datetimes as `DateTimeOffset` values, so related incident dates showed 0001-01-01 | Read as values |
| The Key Vault reference stayed on the placeholder after the secret was set | The pipeline refreshes Key Vault references (`configreferences/appsettings/refresh`), restarts, and checks they're `Resolved` |
| Card text showed literal backslashes | Markdown escaping removed (TextRuns never render markdown) |
| A Teams card alone tagged incidents `soar-actioned` | Tagged only for real response actions |
