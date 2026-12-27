# Phishing starter: one Function, one Logic App, one approval email

The smallest working Sentinel SOAR automation, to learn the pattern before working in the full kit. When Microsoft Defender for Office 365 raises a phishing incident:

1. The Logic App emails an approver: "Soft delete these messages? Approve / Reject".
2. If they approve, it calls one Azure Function.
3. The function asks Defender, through Microsoft Graph, to soft delete the messages.
4. The result is written back to the incident as a comment.

It is standalone: it shares no code with `src/`. Read it top to bottom in about fifteen minutes. Then use [docs/extending.md](../../docs/extending.md) to build the same thing properly inside the kit.

| | |
|---|---|
| Function | [`function/SoftDeletePhishFunction.cs`](function/SoftDeletePhishFunction.cs): HTTP endpoint, 75 lines |
| Backend logic | [`function/PhishRemediator.cs`](function/PhishRemediator.cs): validation, DryRun and the Graph call |
| Logic App | [`logicapp/workflow.json`](logicapp/workflow.json): trigger, approval email, function call, comments |
| Infrastructure | [`infra/main.bicep`](infra/main.bicep): every resource, identity and permission |
| Tests | [`tests/`](tests): 22 unit tests, no Azure needed. CI runs them |
| Sample input | [`sample-request.json`](sample-request.json): what the Logic App sends the function |

A PDF of this document is at [DESIGN.pdf](DESIGN.pdf).

**Not for production.** The starter leaves out:
- a private network, Key Vault, App Insights and an audit table;
- a kill switch, idempotency and protected-account checks;
- Teams cards.

The kit has all of them. The comparison table under [section 7](#7-moving-to-the-full-kit) maps each one. Use the starter in a test tenant.

## 1. What gets deployed

![Phishing starter resources](../../docs/architecture/img/17-starter-resources.png)

Everything goes into the resource group that holds the Sentinel workspace.

| Resource | Name | Why |
|---|---|---|
| Logic App (Consumption) | `la-phish-soft-delete` | Orchestrates the run: reads the incident, sends the approval email, calls the function, writes comments. Pay per action; nothing runs between incidents |
| API connection | `azuresentinel-phish` | Sentinel trigger and "Add comment to incident". Signs in with the Logic App's managed identity |
| API connection | `office365-phish` | "Send approval email". Office 365 Outlook can't use a managed identity, so a person signs it in once in the portal |
| Managed identity | `id-phish-logic` | The Logic App's identity. Has **Microsoft Sentinel Responder** on the workspace, and is the only caller Easy Auth lets into the function |
| Function app (Flex Consumption) | `func-phish-<hash>` | The backend: one HTTP function, .NET 10 isolated |
| Managed identity | `id-phish-func` | The function's identity. Has the one Graph application permission **SecurityAnalyzedMessage.ReadWrite.All**, plus Storage Blob Data Owner on its own storage |
| Storage account | `stphish<hash>` | Function host storage and the deployment package. Shared key off: identity only |
| Automation rule | "Phishing starter: approve, then soft delete" | Order 60. Runs the Logic App for new incidents from Defender for Office 365. One with no email on it ends there |
| Role assignment | Azure Security Insights, **Microsoft Sentinel Automation Contributor** on the resource group | Lets Sentinel run the Logic App. Same as Sentinel's "Manage playbook permissions" |

Nothing holds a secret. Each hop authenticates with a managed identity, apart from the Outlook connection's one-off sign-in. Azure stores that sign-in inside the connection.

## 2. One run, step by step

![Phishing starter flow](../../docs/architecture/img/18-starter-flow.png)

| Step | Where | What happens |
|---|---|---|
| 1 | Sentinel | An incident is created. The automation rule matches it and runs the Logic App with the incident as the trigger body |
| 2 | Logic App: `Get_email_entities`, `Build_messages`, `List_recipients` | Keeps only `MailMessage` entities and builds `messages[]` (network message ID and recipient for each). With no email entities, it comments on the incident and stops |
| 3 | Logic App: `Ask_for_approval` | Sends an actionable "Approve / Reject" email to `approverEmail` and waits up to **4 hours** (`limit.timeout: PT4H`) |
| 4 | Approver | Clicks Approve or Reject. Reject or no answer: a comment says so and **nothing is deleted** |
| 5 | Function `SoftDeletePhish` | `POST /api/phish/soft-delete` with a managed identity token. It checks the body, removes duplicates and, in DryRun, stops there and returns "would soft delete N" |
| 6 | Graph | `POST /security/collaboration/analyzedEmails/remediate` with `action: softDelete`. Graph answers **202** and a `Location` link to the Defender action centre |
| 7 | Logic App: `Comment_result` or `Comment_failure` | Writes the function's summary, or the failure and HTTP status, to the incident. If the function failed, the run is marked Failed too, so it shows up in the run history and in any Logic App failure alert |

Soft delete moves the message to the mailbox's Recoverable Items. It can be undone from the Defender action centre (Move to inbox).

## 3. The function's contract

`POST /api/phish/soft-delete`

```json
{
  "incidentId": "/subscriptions/.../Microsoft.SecurityInsights/Incidents/<id>",
  "approvedBy": "approver@contoso.com",
  "messages": [
    { "networkMessageId": "73ca4154-58d8-43d0-a890-08dc18c52e6d", "recipient": "hannah.jarvis@contoso.com" }
  ]
}
```

| Response | When | Body |
|---|---|---|
| 200 | DryRun, or Graph accepted the soft delete | `{ "status": "dryRun" \| "submitted", "count": 1, "trackingUrl": "...", "summary": "..." }` |
| 400 | Not JSON; no `incidentId`; 0 or more than 50 messages; a message ID that isn't a GUID; a recipient that isn't a plain address | `{ "error": "..." }` |
| 401 | Any caller other than `id-phish-logic` (Easy Auth; the code never runs) | none |
| 413 | Body over 64 KiB (including chunked streams without `Content-Length`) | none |
| 502 | Graph refused (for example 403 because the permission isn't granted yet) | Same shape as 200 with `status: "failed"`; nothing was deleted |

The function validates everything it receives, even though only the Logic App can call it, because it acts on the incident's entity data. Entity values come from email headers, which an attacker writes. Duplicate message and recipient pairs are removed (case-insensitive) before calling Graph. The Logic App's HTTP action has `retryPolicy: none`, so a slow Graph call can't submit the same remediation twice.

## 4. Security model

| Hop | How it is authenticated | Least privilege |
|---|---|---|
| Sentinel to the Logic App | Azure Security Insights app with Microsoft Sentinel Automation Contributor on the resource group | Can only run playbooks |
| Logic App to Sentinel (trigger, comments) | `id-phish-logic`, Microsoft Sentinel Responder on the workspace | Read incidents, comment. Can't change analytics rules or data |
| Logic App to the approver | Office 365 connection, signed in once as a sending mailbox | Sends mail as that mailbox. Use a dedicated service mailbox |
| Logic App to the function | Managed identity token, audience `https://management.azure.com/`. Easy Auth allows only `id-phish-logic`'s client ID and object ID | The function's endpoint is public but rejects everyone else with 401 |
| Function to Graph | `id-phish-func`, application permission SecurityAnalyzedMessage.ReadWrite.All | Email remediation only. No mailbox read, no user changes |
| Function to storage | `id-phish-func`, Storage Blob Data Owner on its own account; shared key off | Its own storage only |

**Approval is the control.** Nothing is deleted without an explicit Approve from the mailbox in `approverEmail`. On top of that, `Phish__DryRun` starts as `true`: even an approved run deletes nothing until you redeploy with `dryRun=false`.

**Known limits:**
- **Approver identity:** Outlook doesn't always return who clicked, so `approvedBy` can be empty. The approval email goes to one mailbox, so only that mailbox can approve.
- **Mail clients:** actionable messages need Outlook and a single-user mailbox, not a shared or group mailbox. Other clients show HTML buttons instead. The workflow sets `ShowHTMLConfirmationDialog` so that link-scanning mail filters can't "click" Approve.
- **The audience:** `https://management.azure.com/` is the audience Microsoft documents for a Consumption Logic App calling a function with a managed identity and no app registration of your own. Easy Auth's allowed-client check is what limits callers to `id-phish-logic`. The kit uses its own app registration and an app role instead.

## 5. Run it locally

Needs the .NET 10 SDK and Azure Functions Core Tools 4.

```sh
cd samples/phishing-starter/function
cp local.settings.sample.json local.settings.json      # DryRun true; git ignores this file
func start
# in another terminal
curl -s -X POST localhost:7071/api/phish/soft-delete \
  -H 'Content-Type: application/json' --data @../sample-request.json
# {"status":"dryRun","count":2,"trackingUrl":null,"summary":"DryRun: would soft delete 2 message(s). ..."}
```

Locally there is no Easy Auth and DryRun never asks for a token, so no Azure sign-in is needed. Unit tests:

```sh
dotnet test --project samples/phishing-starter/tests
```

## 6. Deploy it (test tenant)

You need:
- **On the resource group:** Owner, or Contributor plus User Access Administrator.
- **In Entra:** the right to grant Graph application permissions (Privileged Role Administrator).
- **Defender for Office 365 Plan 2:** email remediation needs it.

```sh
# 1. Infrastructure: identities, function app, Logic App, connections, permissions, automation rule
az deployment group create -g <workspace-rg> -f samples/phishing-starter/infra/main.bicep \
  -p workspaceName=<workspace> approverEmail=<approver@yourtenant>

# 2. Function code (functionAppName is an output of step 1)
cd samples/phishing-starter/function
func azure functionapp publish <functionAppName>
```

3. **Authorise Outlook once.** In the portal open API connections > `office365-phish` > Edit API connection > Authorize, and sign in as the sending mailbox.
4. **Test.** Report a test email as phishing from a test mailbox, or wait for a real Defender for Office 365 phish alert. The incident gets the approval email, then a comment. While `dryRun` is true, the comment says what *would* have been deleted.
5. **Go live.** Redeploy step 1 with `-p dryRun=false`.

**Parameters:**
- `deployAutomationRule=false`: skips the automation rule. Use it if the workspace already runs the kit's `respond-email`, so the two don't both act on the same incident. You can then run the playbook by hand from an incident.
- `grantSentinelPlaybookPermission=false`: skips the role assignment if Sentinel already has playbook permissions on that resource group.

**Remove it:** delete the resources named in section 1, and the automation rule in Sentinel > Automation. Then remove `id-phish-func`'s Graph permission, which Bicep doesn't delete: Entra > Enterprise applications > `id-phish-func` > Permissions.

## 7. Moving to the full kit

The starter has the same shape as the kit: a thin Logic App in front of code that decides and acts. The kit adds what a production SOAR needs:

| Concern | Starter | Kit |
|---|---|---|
| Who decides what to do | The Logic App (one fixed action) | `DecisionEngine.Plan` in code, tested against fixtures |
| Approval | Outlook approval email, one mailbox | Teams Adaptive Card to an approver group, with a timeout, through the shared `approval` workflow |
| Long waits | Logic App webhook (4 hours) | Durable Functions orchestration |
| Repeat runs | None (duplicates are removed within a run) | Idempotency table: an action never runs twice |
| Safety switches | `Phish__DryRun` | `Soar__Mode` (DryRun, ApprovalOnly, Enforce), per-action switches, protected accounts, fan-out caps |
| Audit | Incident comment and Logic App run history | One `SoarAudit_CL` row per step, in Sentinel |
| Network | Public endpoint behind Easy Auth | Private endpoints, VNet integration, firewall |
| Many clients | One deployment | `clients/<client>/soar.config.json` and the client pipeline |

The kit's `respond-email` playbook already does this job, and more. Use the starter to learn the moving parts. Then follow [docs/extending.md](../../docs/extending.md) to add a new automation to the kit, with the [templates](../../templates/README.md).

## 8. Files

```text
samples/phishing-starter/
  DESIGN.md                       this file
  sample-request.json             what the Logic App sends the function
  function/
    PhishStarter.csproj
    Program.cs                    DI: DryRun setting, managed identity, Graph HttpClient
    SoftDeletePhishFunction.cs    the one function (HTTP POST /api/phish/soft-delete)
    PhishRemediator.cs            validation, DryRun, Graph remediate
    host.json
    local.settings.sample.json
  logicapp/
    workflow.json                 Consumption workflow definition (loaded by main.bicep)
  infra/
    main.bicep                    everything, including the Graph permission (Microsoft Graph Bicep extension)
  tests/
    PhishStarter.Tests.csproj
    PhishRemediatorTests.cs       validation, DryRun, Graph request shape, Graph failure
    SoftDeletePhishFunctionTests.cs  HTTP 400s and the sample request
```

CI builds the sample with the solution, runs its tests, and builds and lints `infra/main.bicep` with the rest of the Bicep.

## References

- [analyzedEmail: remediate (Graph v1.0)](https://learn.microsoft.com/graph/api/security-analyzedemail-remediate)
- [Call Azure Functions from workflows: managed identity for Consumption](https://learn.microsoft.com/azure/logic-apps/call-azure-functions-from-workflows)
- [Managed identities in API connections](https://learn.microsoft.com/azure/logic-apps/authenticate-with-managed-identity)
- [Office 365 Outlook connector: Send approval email](https://learn.microsoft.com/connectors/office365/#send-approval-email)
- [Microsoft Sentinel connector: Add comment to incident (V3)](https://learn.microsoft.com/connectors/azuresentinel/)
- [Flex Consumption plan](https://learn.microsoft.com/azure/azure-functions/flex-consumption-plan)
