# GitOps: how changes go live, and how clients stay up to date

What's on `main` is what every client should be running. You change files, someone approves the pull request, and GitHub Actions does the rest.

```text
 issue form ─┐
 builder ────┼─► pull request ─► checks + plain-English review ─► merge to main
 editor ─────┤                                                        │
 auto-update ┘                                          gitops.yml compares main with what's live
                                                         │                                │
                                          only playbooks changed            release or settings changed
                                                         │                                │
                                             sync-playbooks.yml                  deploy-client.yml
                                             live in a minute                 waits for its reviewers
```

## What you change, and what happens

| You change | Where | What happens after merging |
|---|---|---|
| A playbook, or which ones are on | `playbooks/`, `clients/<client>/playbooks/`, `playbooks` in `soar.config.json` | Published to each client that uses it. No deployment, no restart |
| A client's settings | The rest of `clients/<client>/soar.config.json` | A full deployment for that client |
| Which release a client runs | `clients/<client>/release.json` | A full deployment for that client |

`gitops.yml` runs on every merge, and every 4 hours to pick up anything that was missed. It doesn't react to events: it compares `main` with the commit of the last successful deployment, which GitHub records for each environment. So it's safe to run at any time, and a run that failed halfway is finished by the next one. It leaves an environment alone while a deployment there is running or waiting for approval, and it doesn't retry a deployment that failed until something changes. Taking the change back counts: a deployment that failed may have stopped partway, with some of its settings live, so the old state is deployed again.

When two changes to one client are merged close together, the newer one wins. A run that's from an older commit than what was deployed does nothing, and so does running an old job again. A change merged while a deployment is running is picked up by the next run, within 4 hours: run the workflow by hand if it can't wait.

To see the plan without waiting, run **Actions > gitops > Run workflow**. The summary has one line for each environment, with the reason.

## Automatic updates

Each client says how it wants new releases of the kit, in `clients/<client>/release.json`:

```json
{
  "$schema": "../../schemas/release.schema.json",
  "updates": { "automatic": true, "allow": "minor", "waitDays": 3, "merge": "review", "pause": "" },
  "environments": {
    "pilot": { "version": "v1.4.0", "since": "2026-12-01" },
    "prod": { "version": "v1.3.0", "since": "2026-11-20", "follows": "pilot", "soakDays": 7 }
  }
}
```

Every night, `auto-update.yml` opens a pull request for each environment that's ready for a newer release. In this example:

- **pilot** gets the newest `v1.x` release once it's 3 days old.
- **prod** only gets what pilot is running, after 7 days there and only if pilot's last deployment worked.

| Setting | Meaning |
|---|---|
| `automatic` | `false` stops the pull requests. You can still change the version by hand |
| `allow` | The biggest step: `patch` (fixes), `minor` (new features) or `major` (anything) |
| `waitDays` | How long a release must have been out |
| `merge` | `review`: a person merges. `automatic`: it merges once the required checks pass. Either way, if the environment has required reviewers, they still approve the deployment |
| `pause` | Any text stops updates for this client, for example `"change freeze until 10 January"` |
| `follows`, `soakDays` | Only take a release that has run in that environment for this many days |

**To go back**, run `git fetch --tags` and `scripts/Set-ClientRelease.ps1 -Client <client> -Environment <environment> -Version <earlier version>`, and merge the change. It sets the version and brings back the parameter file of that release. Also set `pause`, or the update comes back the next night.

**A client's files have to fit the release it runs**, because the deployment uses that release's schema and templates. The pull request check compares them, and names a setting that release doesn't know. That happens when you go back past the release that added it, or when pilot is ahead of production: both read the same `soar.config.json`, so leave a new setting out until production has caught up.

The kit's own dependencies are kept up to date by Dependabot: GitHub Actions, and NuGet packages apart from major versions. They reach clients in the next release, which you still make by pushing a `vX.Y.Z` tag.

## Safety

- **Nobody can push past review**, once you protect `main`: require a pull request, one approval, and the `ci` checks.
- **Deployments keep their own gate**, once you give `<client>-<environment>` required reviewers.
- **Both depend on your GitHub plan** ([what it needs from GitHub](#what-it-needs-from-github)). Without them, anyone who can push to `main` can change what happens in a client's tenant.
- **The kill switch wins.** While it's on, deployments to that environment stop with a message, so an automatic update can't switch things back on during an incident. See [runbook.md](runbook.md#kill-switch).
- **Playbooks are checked by the release that runs them.** Each release carries the `soar` tool. A playbook that needs something newer stops before it's published.
- **A bad file can't stop the good ones.** The responder keeps the last good playbooks if storage is down or a new file can't be read, refuses a file made for another tenant, and leaves out only the playbook that's broken. An alert says so.
- **Every change can be traced.** The incident comment names the Git commit its playbook came from.

## What it needs from GitHub

The kit itself can live in a public repository, but your deployment repository holding live client configurations (`clients/<client>/`) should be private. GitHub limits what a private repository gets ([environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments), checked 24 December 2026):

| The kit relies on | For | In a private repository |
|---|---|---|
| Branch protection or rulesets on `main` | Review before a change goes live | GitHub Pro, Team or Enterprise |
| Environment variables, and deployment branch rules | Each client's IDs, and deploying from `main` only | GitHub Pro, Team or Enterprise |
| **Required reviewers on an environment** | The second gate, before each deployment | **GitHub Enterprise only** |

On Free, `deploy-client.yml` stops, because it can't read `RESOURCE_GROUP` from the environment. Don't work around that with repository variables: every client would share them.

On Pro or Team, protect `main` before you turn GitOps on. Merging is then the **only** gate: a deployment starts straight after it, so review `release.json` and `soar.config.json` changes as if they were the deployment. Leave `updates.merge` on `review`.

## Set it up

Nothing here runs until you do this. Until then the new workflows skip themselves, and `deploy-client.yml` works by hand as before.

### Once for the repository

1. **Settings > Actions > General**: allow GitHub Actions to create and approve pull requests.
2. **Settings > Branches**: protect `main`. Require a pull request and the `ci` checks. Turn on auto-merge if any client uses `"merge": "automatic"`.
3. **Settings > Secrets and variables > Actions > Variables**: add `GITOPS_ENABLED` = `true`.
4. Create the label `soar-change` for the issue form.

### Once for each client

1. Deploy a release that supports JSON playbooks, by hand, the usual way ([deployment.md](deployment.md)).
2. Copy `clients/_template/release.json` into the client's folder and fill in the version each environment runs now, and today's date as `since`. With both pilot and prod, also set `deployment.incidentsHandledBy` ([deployment.md](deployment.md#pilot-and-prod-side-by-side)).
3. Create the extra GitHub environments. Each needs the same four variables as the main one (`AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_CLIENT_ID`, `RESOURCE_GROUP`) and a deployment branch rule of `main` only:

   | Environment | For | Reviewers |
   |---|---|---|
   | `<client>-<environment>` | Full deployments | Required, as now |
   | `<client>-<environment>-playbooks` | Publishing playbooks | Your choice. None means live a minute after merging, because the pull request was the review |
   | `<client>-<environment>-killswitch` | The kill switch button | None, so it works at 2 am |

4. Add a federated credential for each new environment to the client's `gh-deploy-<client>` app registration, with the subject `repo:<owner>/<repo>:environment:<environment name>`.
5. The deploy identity gives itself **Storage Blob Data Contributor** on the playbook container during the deployment. If its Role Based Access Control Administrator role has a condition listing the roles it can assign, add that one.

A local `clients/dev` folder is git-ignored and has no `release.json`, so GitOps leaves it alone.

### Permissions

A playbook can need a Graph or Defender permission the client hasn't granted. The publish stops and says which. A client admin runs `Grant-AppRoles.ps1` through PIM ([deployment.md section 5](deployment.md#5-grant-api-permissions-client-admin-through-pim)), then run the workflow again. To see what a client needs, and why:

```powershell
./scripts/Get-PermissionMap.ps1 -ConfigPath clients/<client>/soar.config.json | Format-Table
```

## How it fits together

| File | Does |
|---|---|
| `gitops.yml` | Plans, then calls the two below. `scripts/Get-GitOpsPlan.ps1` decides |
| `deploy-client.yml` | A full deployment. Publishes playbooks too |
| `sync-playbooks.yml` | Publishes playbooks only. `scripts/Publish-Playbooks.ps1` |
| `auto-update.yml` | Opens update pull requests. `scripts/Get-UpdatePlan.ps1` decides |
| `change-request.yml` | Turns a SOAR change issue into a pull request. `scripts/Set-SoarConfig.ps1` makes the change |
| `review.yml` | Comments on pull requests in plain English. `tools/soar review` |
| `kill-switch.yml` | The kill switch button. `scripts/Set-KillSwitch.ps1` |

The playbooks a client has switched on are built into one file, `soar-content/playbooks.json`, in that client's own storage account. Only the deploy identity can write that container, apart from the responder's own identity. The responder checks it once a minute and only downloads it when it has changed.

## Removing or renaming a client

Deleting `clients/<client>/` deletes nothing in Azure. The kit goes on handling that client's incidents, gets no more updates, and can't be changed from here. So stop it first, while its files are still there:

1. Undo what shouldn't outlive the kit, such as a device that's still isolated ([runbook.md](runbook.md#undo-what-the-kit-did)). Afterwards it has to be done by hand.
2. Set the mode to `Off` with `scripts/Set-KillSwitch.ps1`, then switch off the automation rules with `-Level AutomationRules -Mode Off` ([runbook.md](runbook.md#kill-switch)).
3. Merge the pull request that deletes `clients/<client>/`.
4. A client admin deletes what's in Azure and Entra, in the table below.
5. Delete the client's GitHub environments, and the offline runners under Settings > Actions > Runners.

| Where | Delete | Notes |
|---|---|---|
| Sentinel workspace | Analytics and automation rules whose names start with `SOAR:` | |
| Sentinel workspace | Role assignments of the responder and Logic App identities (Microsoft Sentinel Responder, Log Analytics Reader) | Once the identities are gone they show as unknown principals |
| Sentinel workspace's resource group | `dce-soar-audit-<client>` and `dcr-soar-audit-<client>` | `SoarAudit_CL` stays, with what the kit did |
| Kit's resource group | The `CanNotDelete` locks, then the group | Its app roles go with the identities. The Key Vault stays soft-deleted for 90 days with purge protection, so deploying the same client name into the same group again needs `az keyvault recover` first |
| Central private DNS, if used | The virtual network links named `vnet-soar-<client>` | |
| Subscription | The Lighthouse delegation (Service providers) and the custom role `SOAR Key Vault Secret Writer (<group>)` | Only if no other environment or offer uses them |
| Subscription | Defender for Cloud plans, if the deployment was run with `enableDefenderSubscriptionPlans=true` | They go on billing. Check what the client had before turning them off |
| Entra | App registrations `soar-responder-<client>` and `gh-deploy-<client>` | |
| Entra and Microsoft 365 | The Teams service account and its licence. `SOAR-Approvers` and `SOAR-Protected-Identities` if nothing else uses them | |
| Defender | Indicators the kit added that shouldn't outlive it | Otherwise they end by themselves (30 days unless `indicators.expiryDays` says otherwise) |

Pilot and prod are separate deployments: do the Azure rows for each, with `-pilot` in the pilot's names.

**Don't rename a client's folder.** The name is part of every Azure resource, so the new name gets a second deployment, with the first still running beside it. The name is only seen by your own team. If it has to change, treat it as a new client and remove the old one.

## To verify in a real tenant

Built and tested locally, including on a real Functions host with a storage emulator. What needs GitHub and Azure to confirm is in [tenant-tests.md](tenant-tests.md): T12 for these workflows, T14 for the upload from the client's runner, T11 for the alert on a rejected playbook, T7 for `respond-undo` in the Defender portal, and T2, T3 and T5 for alerts that are added later.
