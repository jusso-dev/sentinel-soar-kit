# Onboarding

Copied with the rest of this folder for each client. Fill it in as you go, in your private deployment repository. Names, IDs and decisions only: never a password, key or token.

| | |
|---|---|
| Client | |
| Client contact | |
| MSP owner | |
| Defender portal access: GDAP, or accounts in their tenant | |
| Started | |

The steps behind the checklist are in the kit's `docs/deployment.md`. Section numbers are the kit's `DESIGN.md`.

## Questions

1. **Licences.** Microsoft 365 E5 or Defender Suite (previously E5 Security), or separate Defender for Endpoint P2, Defender for Office 365 P2 and Entra ID P2? These decide which quick wins and enrichment fields switch on.
    - Answer:
2. **Portal.** Has the Sentinel workspace been onboarded to the Defender portal yet? If not, when (the Azure portal deadline is 31 March 2027)?
    - Answer:
3. **Threat intel connectors.** Which Microsoft TI connectors are enabled in Sentinel (Microsoft Defender Threat Intelligence connector, any others)? Is `ThreatIntelIndicators` populated?
    - Answer:
4. **Teams.** Which team and channel host SOC cards? Who owns the service account for the Teams connector?
    - Answer:
5. **Approvers.** Who are the named approvers, including after hours? Is the MSP on-call an approver?
    - Answer:
6. **Break-glass and protected assets.** Which accounts are break-glass? Which other accounts must never be touched? Which servers or devices must never be isolated?
    - Answer:
7. **Current Defender settings.** AIR automation level per device group, user reported message settings, whether attack disruption is on, and any existing exclusions.
    - Answer:
8. **Access model.** Azure Lighthouse for the subscription, plus GDAP or named accounts for Entra and Defender? Who can grant the one-off Graph and Defender API admin consent?
    - Answer:
9. **Network.** Full-tunnel VPN in use? It changes how safe device isolation is.
    - Answer:
10. **Pilot group.** Which users and devices form the pilot group?
    - Answer:
11. **Change control.** Any CAB approval or notice period for new automation?
    - Answer:
12. **Reporter notifications.** Does the client want users told the outcome of their phishing reports, and is Defender's own feedback email already on?
    - Answer:
13. **Business hours and time zone** for notification rules and the weekly report.
    - Answer:
14. **Network tier.** standard or strict (section 10)? Does the client already run a hub VNet, Azure Firewall or central private DNS we should use instead of our own?
    - Answer:
15. **Address space.** A free /24 for the SOAR VNet that won't clash with the client's networks.
    - Answer:
16. **Workload ID Premium.** Will the client license it so Conditional Access can lock the deploy identity to the runner's egress IP?
    - Answer:
17. **Policy and Defender for Cloud.** Any existing policy assignments or Defender for Cloud plans at subscription level that our resource group inherits or conflicts with?
    - Answer:

## Checklist

- [ ] Every question above answered
- [ ] Licence flags set in `soar.config.json`
- [ ] Lighthouse offer accepted
- [ ] GDAP relationship or MSP accounts in place for Entra and Defender
- [ ] `rg-soar-prod` created, Sentinel workspace ID recorded
- [ ] `gh-deploy-<client>` app registration with GitHub OIDC federated credential; GitHub environments `<client>-pilot` and `<client>-prod` created with reviewers
- [ ] `SOAR-Protected-Identities` and `SOAR-Approvers` groups created and populated
- [ ] Break-glass accounts also excluded in Defender XDR attack disruption
- [ ] Teams service account created, licensed, added to the SOC channel, excluded from automation
- [ ] Network tier and address space set in `soar.config.json`
- [ ] Network, private endpoints, DNS zones and runner deployed; runner registered to the repo with the `<client>` label
- [ ] Function app, storage, Key Vault and telemetry confirmed unreachable from the internet (test from outside)
- [ ] Logic App access restriction allows only the `AzureSentinel` (and if needed `AzureConnectors`) service tags
- [ ] VNet flow logs turned on by a client admin, and the Azure Activity connector sends the subscription's activity log to Sentinel
- [ ] Policy assignments, locks, diagnostic settings and Defender for Cloud plans in place
- [ ] Conditional Access for workload identities on `gh-deploy-<client>` (if licensed)
- [ ] Release deployed in DryRun; client admin ran `Grant-AppRoles.ps1` through PIM
- [ ] Smoke test passed, first audit row seen
- [ ] DryRun review done, pilot started, full scope signed off
