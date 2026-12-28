"""Architecture diagrams for docs/architecture.md, drawn with the official Azure icon set.

Regenerate after changing infra/:

    brew install graphviz            # once
    uv run --with diagrams python docs/architecture/render.py

Writes PNGs to docs/architecture/img/. Names and roles come from infra/main.bicep, infra/modules/rbac*.bicep,
infra/modules/network.bicep, infra/modules/firewall.bicep and scripts/SoarPermissionMap.psd1; keep them in step.
"""

from pathlib import Path

from diagrams import Cluster, Diagram, Edge
from diagrams.azure.compute import FunctionApps, VMLinux
from diagrams.azure.identity import (
    AppRegistrations,
    EntraManagedIdentities,
    EntraPrivlegedIdentityManagement,
    Groups,
    Users,
)
from diagrams.azure.integration import APIConnections, LogicApps
from diagrams.azure.intune import ExchangeAccess
from diagrams.azure.managementgovernance import AzureLighthouse, Policy
from diagrams.azure.general import Powershell, Templates
from diagrams.azure.managementgovernance import Alerts
from diagrams.azure.monitor import ApplicationInsights, DiagnosticsSettings, LogAnalyticsWorkspaces
from diagrams.azure.networking import (
    DNSZones,
    Firewalls,
    Nat,
    NetworkSecurityGroups,
    PrivateLink,
    RouteTables,
    Subnet,
)
from diagrams.azure.other import AzureMonitorDashboard, Azurite, DataCollectionRules, PrivateEndpoints
from diagrams.azure.security import ConditionalAccess, Defender, KeyVaults, MicrosoftDefenderForCloud, Sentinel
from diagrams.azure.storage import BlobStorage, QueuesStorage, StorageAccounts, TableStorage
from diagrams.onprem.ci import GithubActions
from diagrams.onprem.vcs import Github
from diagrams.programming.language import Csharp
from diagrams.saas.chat import Teams

OUT = Path(__file__).parent / "img"
OUT.mkdir(exist_ok=True)

GRAPH = {
    "fontname": "Helvetica",
    "fontsize": "22",
    "pad": "0.5",
    "nodesep": "0.7",
    "ranksep": "1.1",
    "splines": "spline",
    "labelloc": "t",
}
NODE = {"fontname": "Helvetica", "fontsize": "12"}
EDGE = {"fontname": "Helvetica", "fontsize": "11", "color": "#5b6770"}

# Boundary styles: Microsoft-operated, client tenant, client VNet, provider (MSP), external.
MS = {"bgcolor": "#eef4fb", "pencolor": "#0078d4", "style": "rounded", "fontsize": "15", "fontname": "Helvetica Bold"}
TENANT = {"bgcolor": "#f6f8fa", "pencolor": "#24292f", "style": "rounded,dashed", "fontsize": "15", "fontname": "Helvetica Bold"}
RG = {"bgcolor": "#ffffff", "pencolor": "#8a8886", "style": "rounded", "fontsize": "14", "fontname": "Helvetica Bold"}
VNET = {"bgcolor": "#eaf6ea", "pencolor": "#107c10", "style": "rounded", "fontsize": "14", "fontname": "Helvetica Bold"}
SUBNET = {"bgcolor": "#f7fcf7", "pencolor": "#6bb36b", "style": "rounded,dashed", "fontsize": "12", "fontname": "Helvetica"}
MSP = {"bgcolor": "#fdf3e7", "pencolor": "#ca5010", "style": "rounded,dashed", "fontsize": "15", "fontname": "Helvetica Bold"}
EXT = {"bgcolor": "#f3f0f9", "pencolor": "#5c2d91", "style": "rounded,dashed", "fontsize": "15", "fontname": "Helvetica Bold"}

PRIVATE = {"color": "#107c10", "penwidth": "1.6"}
PUBLIC = {"color": "#d13438", "penwidth": "1.6"}
TOKEN = {"color": "#0078d4", "style": "dashed"}


def diagram(name: str, title: str, direction: str = "LR"):
    return Diagram(
        title,
        filename=str(OUT / name),
        outformat="png",
        show=False,
        direction=direction,
        graph_attr=GRAPH,
        node_attr=NODE,
        edge_attr=EDGE,
    )


# 1. Solution overview -------------------------------------------------------------------------------------------
with diagram("01-overview", "Sentinel SOAR kit: solution overview"):
    with Cluster("Detection (Microsoft, client tenant)", graph_attr=MS):
        xdr = Defender("Defender XDR\nalerts and incidents")
        analytics = Sentinel("SOAR analytics rules\nbreak-glass, PIM, OAuth")
        sentinel = Sentinel("Sentinel incident")
        rules = Sentinel("Automation rules\norder 1 to 55")

    with Cluster("Client subscription: rg-soar-<env>", graph_attr=TENANT):
        logic = LogicApps("la-soar-<client>\nLogic App Standard\n7 trigger + 2 helper\nworkflows")
        func = FunctionApps("func-soar-<client>\nresponder\n.NET 10, Durable")
        with Cluster("Responder dependencies (private endpoints)", graph_attr=RG):
            vault = KeyVaults("Key Vault\nworkflow URLs")
            state = TableStorage("Storage\nDurable state,\nidempotency")
            appi = ApplicationInsights("App Insights\n(via AMPLS)")
            dcr = DataCollectionRules("DCE + DCR\naudit ingestion")

    with Cluster("Response targets (Microsoft APIs)", graph_attr=MS):
        graph = AppRegistrations("Microsoft Graph\nusers, risky users, email,\ninbox rules, OAuth grants,\nAdvanced Hunting")
        mde = Defender("Defender for Endpoint API\nisolate, scan, collect,\nindicators")
        arm = Sentinel("Sentinel incidents API\ncomment, tag, close")
        audit_table = LogAnalyticsWorkspaces("SoarAudit_CL\n(Sentinel workspace)")

    teams = Teams("SOC Teams channel")
    approver = Users("SOAR-Approvers")

    xdr >> sentinel
    analytics >> sentinel
    sentinel >> rules >> Edge(label="run playbook") >> logic
    logic >> Edge(label="POST /api/incidents/{type}\nMI token", **PRIVATE) >> func
    func >> Edge(label="post card\n(approval needed)", constraint="false") >> logic
    logic >> Edge(label="card, wait") >> teams
    approver >> Edge(label="approve / deny") >> teams
    func >> Edge(**PRIVATE) >> [vault, state, appi]
    func >> Edge(label="audit row", **PRIVATE) >> dcr >> audit_table
    func >> graph
    func >> mde
    func >> Edge(label="write-back") >> arm


# 2. Network topology --------------------------------------------------------------------------------------------
with diagram("02-network", "Network topology (standard and strict tiers)", direction="TB"):
    with Cluster("Microsoft-operated, public", graph_attr=MS):
        sentinel = Sentinel("Sentinel automation\n(AzureSentinel tag)")
        connectors = APIConnections("Managed connectors\nSentinel, Teams, O365\n(AzureConnectors tag, optional)")

    with Cluster("vnet-soar-<client>  (one per client, never peered; NSG on every subnet, deny by default)", graph_attr=VNET):
        with Cluster("snet-logic-integration /26", graph_attr=SUBNET):
            logic = LogicApps("Logic App Standard\nin: AzureSentinel tag\nout: VNet integration")
        with Cluster("snet-func-integration /26", graph_attr=SUBNET):
            func = FunctionApps("Function app (Flex)\nin: private endpoint only\nout: route all")
        with Cluster("snet-runner /28", graph_attr=SUBNET):
            runner = VMLinux("vm-soar-runner\nno public IP")
        with Cluster("snet-private-endpoints /27", graph_attr=SUBNET):
            pe_func = PrivateEndpoints("PE: Function")
            pe_logic = PrivateEndpoints("PE: Logic App")
            pe_st = PrivateEndpoints("PE: 2 storage accounts\nblob, queue, table, file")
            pe_kv = PrivateEndpoints("PE: Key Vault")
            pe_ampls = PrivateLink("PE: AMPLS\nApp Insights, DCE,\nSentinel workspace")
        dns = DNSZones("10 privatelink.*\nDNS zones")
        with Cluster("Egress (one of)", graph_attr=SUBNET):
            nat = Nat("standard:\nNAT gateway\nNSG 443 to tags")
            fw = Firewalls("strict:\nFirewall Basic\nFQDN allowlist\n(UDR 0.0.0.0/0)")

    with Cluster("Allowed egress destinations, 443", graph_attr=MS):
        apis = AppRegistrations("Responder: login, graph,\napi.security, management,\n<dce>.ingest.monitor\nLogic App: login, management,\n*.common.logic-azure.com,\n*.azure-apim.net")
        gh = Github("GitHub + package\nmirrors (runner only)")

    sentinel >> Edge(label="HTTPS trigger", **PUBLIC) >> logic
    connectors >> Edge(label="callbacks", **PUBLIC) >> logic
    logic >> Edge(label="Entra token", **PRIVATE) >> pe_func
    pe_func >> Edge(**PRIVATE) >> func
    func >> Edge(**PRIVATE) >> [pe_st, pe_kv, pe_ampls, pe_logic]
    runner >> Edge(label="deploy (SCM)", **PRIVATE) >> pe_func
    pe_func >> Edge(style="dotted", color="#8a8886") >> dns
    func >> Edge(color="#5b6770") >> [nat, fw]
    runner >> Edge(color="#5b6770") >> [nat, fw]
    logic >> Edge(label="connectors, ARM", color="#5b6770") >> nat
    logic >> Edge(color="#5b6770") >> fw
    nat >> apis
    fw >> apis
    fw >> Edge(style="dotted") >> gh


# 3a. Runtime identities -----------------------------------------------------------------------------------------
with diagram("03-runtime-identities", "Runtime identities and what each may touch"):
    with Cluster("Callers", graph_attr=TENANT):
        sentinel_sp = Sentinel("Azure Security Insights\n(Sentinel service SP)")
        logic_mi = EntraManagedIdentities("la-soar-<client>\nsystem-assigned MI")
        teams_acct = Users("svc-soar-teams\nlicensed, no admin roles\n(Teams + O365 connections)")
    responder = EntraManagedIdentities("id-soar-responder\nuser-assigned MI\n(only identity that acts)")

    with Cluster("Azure RBAC (resource scope)", graph_attr=RG):
        rg = Policy("rg-soar-<env>\nSentinel Automation\nContributor")
        ws = Sentinel("Sentinel workspace\nSentinel Responder,\nLog Analytics Reader")
        st = StorageAccounts("stsoarfn\nBlob Data Owner, Queue +\nTable Data Contributor")
        kv = KeyVaults("kv-soar\nKey Vault Secrets User")
        mon = ApplicationInsights("appi-soar, dcr-soar-audit\nMonitoring Metrics\nPublisher")

    with Cluster("Entra app roles (Grant-AppRoles.ps1, by a client admin)", graph_attr=MS):
        resp_app = AppRegistrations("soar-responder app reg\nResponder.Invoke")
        graph = AppRegistrations("Microsoft Graph\n4 always + per quick win\n(see table 4.2)")
        mde = Defender("WindowsDefenderATP\nTi.ReadWrite.All + device\nroles if deviceMalware on")

    teams = Teams("SOC channel\n(member only)")

    sentinel_sp >> rg
    logic_mi >> Edge(**TOKEN) >> resp_app
    logic_mi >> ws
    logic_mi >> mon
    teams_acct >> teams
    responder >> [ws, st, kv, mon]
    responder >> Edge(**TOKEN) >> [graph, mde]


# 3b. Deploy and human access ------------------------------------------------------------------------------------
with diagram("04-deploy-and-admin-identities", "Deploy and human access"):
    with Cluster("GitHub", graph_attr=EXT):
        gh = GithubActions("deploy-client.yml\nenvironment with reviewers")
    with Cluster("Provider (MSP) tenant", graph_attr=MSP):
        eng = Users("MSP engineers")
        lh = AzureLighthouse("Lighthouse delegation\neligible (PIM)")

    with Cluster("Client tenant", graph_attr=TENANT):
        deploy = AppRegistrations("gh-deploy-<client>\nOIDC federated credential\nno secret")
        admin = EntraPrivlegedIdentityManagement("Client admin\nthrough Entra PIM")
        with Cluster("Azure RBAC", graph_attr=RG):
            rg = Policy("rg-soar-<env>\nContributor, RBAC Admin (conditioned),\nResource Policy Contributor,\nLocks Contributor")
            ws = Sentinel("Sentinel workspace\nSentinel Contributor,\nLog Analytics Contributor")
            kv = KeyVaults("kv-soar\nSOAR Key Vault Secret Writer\n(setSecret only, no read)")
        with Cluster("Entra", graph_attr=MS):
            graph = AppRegistrations("Graph Application.Read.All\n(drift check)\nResponder.Invoke (smoke test)")
            grants = EntraManagedIdentities("App role grants to\nid-soar-responder and\nla-soar MI")

    gh >> Edge(label="OIDC", **TOKEN) >> deploy
    deploy >> [rg, ws, kv]
    deploy >> Edge(**TOKEN) >> graph
    admin >> Edge(label="Grant-AppRoles.ps1\nAppRoleAssignment.ReadWrite.All", style="bold") >> grants
    eng >> lh >> Edge(label="Sentinel Contributor,\nLogic App Contributor,\nContributor (deploy group)") >> rg


# 4. Trust boundaries --------------------------------------------------------------------------------------------
with diagram("05-trust-boundaries", "Trust boundaries", direction="LR"):
    with Cluster("B1  Provider (MSP) tenant", graph_attr=MSP):
        engineers = Users("MSP engineers\neligible via PIM")
        lighthouse = AzureLighthouse("Azure Lighthouse")

    with Cluster("B2  GitHub", graph_attr=EXT):
        repo = Github("Repo, release tags,\nenvironments + reviewers")

    with Cluster("B3  Microsoft-operated multi-tenant services", graph_attr=MS):
        sentinel_svc = Sentinel("Sentinel automation")
        connectors = APIConnections("Managed connectors")
        teams = Teams("Teams")
        apis = AppRegistrations("Graph, Defender,\nARM, Entra")

    with Cluster("B4  Client tenant", graph_attr=TENANT):
        rg = Policy("rg-soar-<env>\nAzure control plane")
        groups = Groups("SOAR-Protected-Identities\nSOAR-Approvers")
        admin = EntraPrivlegedIdentityManagement("Client admin (PIM)")
        with Cluster("B5  Client SOAR VNet", graph_attr=VNET):
            logic = LogicApps("Logic App\nonly public inbound")
            func = FunctionApps("Responder\nprivate only")
            data = KeyVaults("Key Vault, storage,\nAMPLS")
            runner = VMLinux("Deploy runner")

    engineers >> lighthouse >> Edge(label="T1 delegated RBAC") >> rg
    runner >> Edge(label="deploy") >> rg
    repo >> Edge(label="T2 OIDC", **TOKEN) >> runner
    sentinel_svc >> Edge(label="T3", **PUBLIC) >> logic
    connectors >> Edge(**PUBLIC) >> logic
    logic >> Edge(label="T4 MI token", **PRIVATE) >> func
    func >> Edge(**PRIVATE) >> data
    func >> Edge(label="T5 egress", **PUBLIC) >> apis
    logic >> Edge(label="T6") >> teams
    func >> Edge(label="T7 live checks") >> groups
    admin >> Edge(label="T8 grants") >> apis


# 5. Approval flow -----------------------------------------------------------------------------------------------
with diagram("06-incident-flow", "Incident and approval flow"):
    sentinel = Sentinel("1 Incident +\nautomation rule")
    trigger = LogicApps("2 respond-*\nworkflow")
    func = FunctionApps("3 Responder\nenrich, guard,\ndecide")
    approval = LogicApps("4 approval\nworkflow")
    teams = Teams("5 Card in\nSOC channel")
    approver = Users("6 Approver")
    target = AppRegistrations("8 Graph / Defender\naction")
    write = Sentinel("9 Comment +\ntags")
    audit = DataCollectionRules("9 SoarAudit_CL")

    sentinel >> trigger >> Edge(label="202") >> func
    func >> Edge(label="card +\ninstanceId") >> approval >> teams
    approver >> Edge(label="approve / deny") >> teams
    approval >> Edge(label="7 POST /api/approvals/{id}", constraint="false", **PRIVATE) >> func
    func >> Edge(label="re-check approver,\nguards, mode") >> target
    func >> [write, audit]


# 6. Deployment path ---------------------------------------------------------------------------------------------
with diagram("07-deployment", "Deployment path"):
    with Cluster("GitHub", graph_attr=EXT):
        release = Github("Release vX.Y.Z\nzip, ARM JSON,\nSHA256SUMS")
        env = GithubActions("deploy-client.yml\n<client>-prod env\nrequired reviewers")

    with Cluster("Client tenant", graph_attr=TENANT):
        with Cluster("vnet-soar-<client>", graph_attr=VNET):
            runner = VMLinux("runner\n[soar-deploy,\n<client>, <env>]")
        sp = AppRegistrations("gh-deploy-<client>")
        arm = Policy("1 Bicep pass 1\nno automation rules")
        func = FunctionApps("2 Flex publish\nprivate SCM")
        logic = LogicApps("3 Workflows\nzip deploy")
        arm2 = Sentinel("4 Bicep pass 2\nautomation rules")
        kv = KeyVaults("5 Workflow URLs\nset only")
        check = EntraManagedIdentities("6 Test-AppRoles.ps1\n7 DryRun smoke test")

    release >> env >> runner
    runner >> Edge(label="OIDC", **TOKEN) >> sp
    runner >> arm >> func >> logic >> arm2 >> kv >> check


# 8. Responder runtime -------------------------------------------------------------------------------------------
with diagram("08-responder-runtime", "Inside the responder: functions, layers and dependencies"):
    with Cluster("la-soar-<client> (Logic App Standard)", graph_attr=RG):
        wf_respond = LogicApps("notify, respond-*\n(7 thin workflows)")
        wf_approval = LogicApps("approval\n(card, wait)")
        wf_post = LogicApps("post-card\n(card, optional email)")

    with Cluster("func-soar-<client>  (Soar.Responder, .NET 10 isolated, Flex FC1)", graph_attr=VNET):
        with Cluster("HTTP triggers  (Easy Auth + CallerAuthorizer)", graph_attr=SUBNET):
            t_incident = FunctionApps("IncidentHttpTrigger\nPOST /api/incidents/{type}\n4 MiB max, always 202")
            t_approval = FunctionApps("ApprovalCallbackTrigger\nPOST /api/approvals/{id}\n64 KiB max")
        timer = FunctionApps("WeeklyReport\ntimer, Sun 22:00 UTC")
        with Cluster("Durable Functions  (hub SoarResponder)", graph_attr=SUBNET):
            orch = FunctionApps("IncidentOrchestrator\n(IncidentWorkflow)")
            acts = FunctionApps("Activities\nPlan, RequestApproval,\nValidateApproval,\nRunStep, WriteBack")
        with Cluster("Soar.Core", graph_attr=SUBNET):
            enrich = Sentinel("Enrichment\n9 sources")
            engine = Policy("DecisionEngine\nplan + fan-out caps")
            guards = ConditionalAccess("Guards\nprotected identity,\ndevice, allowlist")
            actions = Defender("13 actions\nResponseActionBase")
        with Cluster("Soar.Clients  (MI tokens, retry policy)", graph_attr=SUBNET):
            clients = EntraManagedIdentities("Graph, Defender,\nSentinel (ARM, KQL),\nworkflow clients")

    with Cluster("State and telemetry (private endpoints)", graph_attr=RG):
        hub = StorageAccounts("stsoarfn\nDurable task hub\n(tables, queues, blobs)")
        idem = TableStorage("SoarIdempotency\ntable")
        kv = KeyVaults("Key Vault\nworkflow URLs")
        dcr = DataCollectionRules("DCE + DCR\nSoarAudit_CL")
        appi = ApplicationInsights("App Insights\nlogs, traces")

    with Cluster("Microsoft APIs", graph_attr=MS):
        graph = AppRegistrations("Graph")
        mde = Defender("Defender for\nEndpoint API")
        arm = Sentinel("Sentinel incidents\n+ Log Analytics query")

    wf_respond >> Edge(label="MI token", **PRIVATE) >> t_incident
    wf_approval >> Edge(label="decision", **PRIVATE) >> t_approval
    t_incident >> Edge(label="StartIfNew") >> orch
    t_approval >> Edge(label="raise event\nApprovalDecision") >> orch
    orch >> acts
    acts >> enrich >> engine
    acts >> actions >> guards
    actions >> idem
    actions >> dcr
    timer >> clients
    [enrich, actions, guards] >> clients
    clients >> Edge(**TOKEN) >> [graph, mde, arm]
    clients >> Edge(label="card / approval request\n(URLs from Key Vault refs)", style="dotted", constraint="false") >> wf_approval
    clients >> Edge(style="dotted", constraint="false") >> wf_post
    orch >> Edge(**PRIVATE) >> hub
    clients >> Edge(style="dotted", label="Key Vault refs\n(app settings)") >> kv
    acts >> Edge(style="dotted") >> appi


# 9. Orchestration -----------------------------------------------------------------------------------------------
with diagram("09-orchestration", "IncidentOrchestrator: one run per incident and playbook"):
    start = FunctionApps("Start\nid = {playbook}-{sha256[:32]}\nrestart only if Failed\nor Terminated")
    plan = FunctionApps("1 PlanActivity\nenrich, plan, read mode\nand approval timeout")
    off = Policy("Mode Off?\nreturn, nothing written")
    auto = Defender("2 Auto steps\nRunStepActivity each\n(Enforce: run,\nDryRun: no API call)")
    request = LogicApps("3 RequestApprovalActivity\ncard to approval workflow")
    wait = FunctionApps("4 WaitForExternalEvent\nApprovalDecision\n30 min High, 4 h other")
    validate = Groups("5 ValidateApprovalActivity\napprover in SOAR-Approvers,\nenabled, not a target")
    approved = Defender("6 Approved steps\nRunStepActivity,\nApprovedBy = UPN")
    write = Sentinel("7 WriteBackActivity\nskip rows, comment,\nlabels")

    start >> plan >> auto >> request >> wait >> validate >> approved >> write
    plan >> Edge(style="dotted", label="Off") >> off
    validate >> Edge(label="not-approver or self-approval:\nre-post, max 3 rounds", style="dashed", constraint="false") >> request
    wait >> Edge(label="timed-out: skip all", style="dashed", color="#d13438") >> write
    validate >> Edge(label="denied: skip all", style="dashed", color="#d13438") >> write
    auto >> Edge(label="no approval needed", style="dotted", constraint="false") >> write


# 10. Action pipeline --------------------------------------------------------------------------------------------
with diagram("10-action-pipeline", "Every response action: the shared pipeline (ResponseActionBase)"):
    request = FunctionApps("RunStepActivity\nActionRequest")
    with Cluster("Checks, in order; each refusal still writes an audit row", graph_attr=RG):
        kill = Policy("1 Kill switch\nSoar:Mode Off,\nper-action Enabled")
        idem = TableStorage("2 Idempotency\nsha256(incident, action,\ntarget); repeat returns\nstored result")
        guards = ConditionalAccess("3 Guards (fail closed)\nprotected identity,\nprotected device, allowlist")
        appr = Groups("4 Approval\ngated action needs a\nnamed approver")
        dry = Policy("5 DryRun\nno API call")
    execute = Defender("6 Execute\nGraph or Defender call")
    record = TableStorage("Idempotency write\n(only on success)")
    audit = DataCollectionRules("7 One audit row\nSoarAudit_CL")

    request >> kill >> idem >> guards >> appr >> dry >> execute >> record >> audit
    dry >> Edge(style="dashed", label="DryRun") >> audit


# 11. Playbooks --------------------------------------------------------------------------------------------------
with diagram("11-playbooks", "Playbook catalogue: automation rule, workflow, planned actions"):
    rows = [
        ("2  Notify: every new incident", "notify", "notify-teams (High; Medium in hours;\nbreak-glass and PIM priority)\nclose-incident (known benign)"),
        ("50  Respond: compromised user\nIdP, MDI, MDCA + Entra account", "respond-user", "revoke-sessions  AUTO\nconfirm-compromised  AUTO High / APPROVAL\ndisable-user  APPROVAL (High)"),
        ("51  Respond: compromised device\nMDE, Medium or High", "respond-device", "run-av-scan  AUTO\ncollect-package  AUTO\nisolate-device  APPROVAL\nblock-indicator (hash)"),
        ("52  Respond: phishing\nMDO phish / malware alerts", "respond-email", "soft-delete-email  AUTO / APPROVAL\nclickers: revoke, confirm,\nforce password change  APPROVAL"),
        ("53  Respond: known-bad indicator\nIP, URL or file hash", "respond-ioc", "block-indicator (TI match only)\nhash, URL  AUTO\nIP, domain  APPROVAL"),
        ("54  Respond: inbox rule\nor forwarding", "respond-inbox-rule", "delete-inbox-rule  APPROVAL"),
        ("55  Respond: risky OAuth consent", "respond-oauth-consent", "revoke-oauth-grant  APPROVAL\nrevoke-sessions  APPROVAL"),
    ]
    rows.reverse()  # Graphviz stacks the first node at the bottom in LR; reverse so notify (order 2) reads at the top.
    with Cluster("Sentinel automation rules (order, condition)", graph_attr=MS):
        rule_nodes = [Sentinel(r[0]) for r in rows]
    with Cluster("Logic App workflows (POST to responder, fail unless 202)", graph_attr=RG):
        wf_nodes = [LogicApps(r[1]) for r in rows]
    with Cluster("Responder plan (before mode and fan-out caps)", graph_attr=VNET):
        plan_nodes = [FunctionApps(r[2]) for r in rows]
    for rule, wf, plan in zip(rule_nodes, wf_nodes, plan_nodes):
        rule >> wf >> plan


# 12. Data and state ---------------------------------------------------------------------------------------------
with diagram("12-data-and-state", "Where state and records live", direction="TB"):
    func = FunctionApps("Responder\n(id-soar-responder)")
    logic = LogicApps("Logic App\n(system MI)")

    with Cluster("stsoarfn  (shared key off, identity only)", graph_attr=RG):
        hub_tables = TableStorage("SoarResponderInstances,\nSoarResponderHistory")
        hub_queues = QueuesStorage("Durable control and\nwork-item queues")
        hub_blobs = BlobStorage("Leases, large payloads,\napp-package (Flex)")
        idem = TableStorage("SoarIdempotency\nPK = key[0..2], RK = key\nStatus, Message, ExternalId")
    with Cluster("stsoarla  (Logic App runtime)", graph_attr=RG):
        la_store = StorageAccounts("Workflow state,\ncontent share")
    kv = KeyVaults("kv-soar\napproval-workflow-url,\npost-card-workflow-url")
    with Cluster("Client Sentinel workspace", graph_attr=MS):
        audit = LogAnalyticsWorkspaces("SoarAudit_CL\n90 d interactive, 730 d total")
        incidents = Sentinel("SecurityIncident\ncomments, labels")
    with Cluster("law-soar-telemetry", graph_attr=RG):
        appi = ApplicationInsights("App Insights\n30 d, Entra auth only")

    func >> Edge(**PRIVATE) >> [hub_tables, hub_queues, hub_blobs, idem]
    func >> Edge(label="Key Vault refs", style="dotted") >> kv
    func >> Edge(label="Logs Ingestion API\nvia DCE + DCR") >> audit
    func >> Edge(label="ARM write-back") >> incidents
    func >> Edge(style="dotted") >> appi
    logic >> la_store


# 13. Observability ----------------------------------------------------------------------------------------------
with diagram("13-observability", "Observability: logs, audit, alerts and detections on the kit itself"):
    with Cluster("SOAR resources", graph_attr=RG):
        func = FunctionApps("Function app")
        logic = LogicApps("Logic App")
        others = KeyVaults("Key Vault, storage,\nNSGs, firewall")
    diag = DiagnosticsSettings("Diagnostic setting\nsoar-to-sentinel\nallLogs / audit, AllMetrics")
    appi = ApplicationInsights("App Insights\n(workspace-based)")
    with Cluster("Client Sentinel workspace", graph_attr=MS):
        ws = LogAnalyticsWorkspaces("FunctionAppLogs, Logic App,\nKey Vault, storage logs")
        audit = LogAnalyticsWorkspaces("SoarAudit_CL")
        rules = Sentinel("Analytics rules on the kit\nprotected target, runaway,\nfailed actions")
    with Cluster("Azure Monitor alerts  ->  ag-soar-oncall (email)", graph_attr=RG):
        a1 = Alerts("logic-run-failures\nany failed run, 5 min, sev 1")
        a2 = Alerts("function-exceptions\n> 5 per hour, sev 2")
        a3 = Alerts("zero-invocations\nincidents but no\nIncidentHttpTrigger, 4 h, sev 1")
    soc = Teams("SOC: new SOAR\nincident")

    [func, logic, others] >> diag >> ws
    func >> appi
    func >> Edge(label="one row per step") >> audit
    audit >> rules >> soc
    logic >> a1
    appi >> a2
    ws >> a3


# 14. Configuration flow -----------------------------------------------------------------------------------------
with diagram("14-config-flow", "Client configuration: from soar.config.json to app settings"):
    with Cluster("GitHub (main)", graph_attr=EXT):
        cfg = Github("clients/<client>/\nsoar.config.json\n(IDs only, no secrets)")
        schema = GithubActions("CI client-config\nschema + Test-ClientConfig.ps1")
    with Cluster("deploy-client.yml on the client runner", graph_attr=EXT):
        conv = Powershell("ConvertTo-AppSettings.ps1\nSoar__* settings,\nrefuses secret-like values")
        params = Templates("params.<env>.bicepparam\nloadJsonContent:\nclient, tier, quickWins")
    main = Policy("infra/main.bicep\nunion(defaults, soar,\ninfra settings)")
    with Cluster("Client tenant", graph_attr=TENANT):
        app = FunctionApps("Function app settings\nSoar__Mode, Soar__Actions__*,\nprotected groups, caps")
        kv = KeyVaults("Key Vault references\nworkflow URLs")
        rules = Sentinel("Automation and analytics\nrules enabled per\nquick win")
        opts = Policy("SoarOptions\nre-read per action\n(kill switch)")

    cfg >> schema
    cfg >> conv >> main
    cfg >> params >> main
    main >> [app, rules]
    kv >> Edge(style="dotted") >> app
    app >> opts


# 15. Local harness ----------------------------------------------------------------------------------------------
with diagram("15-local-harness", "Local development harness (Aspire, never a deploy path)"):
    with Cluster("Developer machine", graph_attr=EXT):
        apphost = Csharp("Soar.AppHost\nAspire 17\nrefuses publish mode")
        dash = AzureMonitorDashboard("Aspire dashboard\nlogs, traces, metrics\n(OTLP)")
        with Cluster("Docker (named context)", graph_attr=SUBNET):
            azurite = Azurite("Azurite\nblob, queue, table\nDurable task hub")
        func = FunctionApps("responder\nfunc host 4.16+\nOffline clients,\nplaceholder IDs")
        replay = Csharp("replay\nposts a fixture\nfrom tests/fixtures")
    azure = Sentinel("Azure, Graph, Defender\n(not called locally)")

    apphost >> [azurite, func, replay]
    replay >> Edge(label="POST /api/incidents/{type}") >> func
    func >> Edge(label="AzureWebJobsStorage") >> azurite
    func >> Edge(label="SOAR_ASPIRE_HOSTED\nOpenTelemetry", style="dotted") >> dash
    func >> Edge(label="OFFLINE stubs only", style="dashed", color="#d13438") >> azure


# 16. Extending: what a new playbook touches ---------------------------------------------------------------------
with diagram("16-extending", "Adding a playbook: what you write and what you get for free"):
    with Cluster("You write  (templates/, scripts/New-SoarPlaybook.ps1)", graph_attr=MSP):
        rule = Sentinel("Automation rule\nsentinelAutomationRules.bicep\norder 56+, quick win")
        wf = LogicApps("respond-<name>\ncopied from notify\nby New-SoarPlaybook.ps1")
        plan = Policy("Plan method\nDecisionEngine.cs\nactions, Auto or Approval")
        cfg = Templates("PlaybookTypes, QuickWins,\nschema, client configs,\npermission map")
        tests = Csharp("Fixture, plan tests,\ndecision snapshot")
    with Cluster("Already there, shared by every playbook", graph_attr=VNET):
        intake = FunctionApps("Intake\nauth, size, parse,\nvalidate, dedupe")
        orch = FunctionApps("Orchestration\nmode, approval cards,\ntimeouts, write-back")
        pipe = ConditionalAccess("Action pipeline\nkill switch, idempotency,\nguards, DryRun, audit")
        approval = LogicApps("approval, post-card\nworkflows")
    rule >> wf >> intake >> orch >> pipe
    orch >> approval
    plan >> Edge(style="dashed", label="called by") >> orch
    cfg >> Edge(style="dotted") >> plan
    tests >> Edge(style="dotted") >> plan


# 17. Phishing starter: resources --------------------------------------------------------------------------------
with diagram("17-starter-resources", "Phishing starter (samples/phishing-starter): what infra/main.bicep deploys"):
    with Cluster("Sentinel workspace", graph_attr=MS):
        mdo = Defender("Defender for Office 365\nphish alert")
        incident = Sentinel("Incident\nMailMessage entities")
        rule = Sentinel("Automation rule\norder 60\nMDO + phish title")
    with Cluster("Sample resources (same resource group)", graph_attr=MSP):
        with Cluster("Logic App side", graph_attr=RG):
            logic = LogicApps("la-phish-soft-delete\nLogic App (Consumption)")
            sconn = APIConnections("azuresentinel\nmanaged identity")
            oconn = APIConnections("office365\nauthorise once")
            lid = EntraManagedIdentities("id-phish-logic\nSentinel Responder")
        with Cluster("Function side", graph_attr=VNET):
            func = FunctionApps("func-phish-*\nFlex, .NET 10\nEasy Auth: id-phish-logic only\nPhish__DryRun")
            fid = EntraManagedIdentities("id-phish-func\nSecurityAnalyzedMessage\n.ReadWrite.All")
            st = StorageAccounts("st-phish-*\nshared key off\napp package")
    with Cluster("Microsoft APIs", graph_attr=MS):
        outlook = ExchangeAccess("Office 365 Outlook\napproval email")
        graph = AppRegistrations("Microsoft Graph\nanalyzedEmails/remediate")
    approver = Users("Approver\none user mailbox")

    mdo >> incident >> rule >> Edge(label="run playbook") >> logic
    logic >> Edge(style="dotted") >> [sconn, oconn, lid]
    logic >> Edge(label="POST /api/phish/soft-delete\nMI token", **PRIVATE) >> func
    func >> Edge(style="dotted") >> [fid, st]
    oconn >> outlook >> approver
    fid >> Edge(label="softDelete") >> graph
    sconn >> Edge(label="comment", constraint="false", style="dashed") >> incident


# 18. Phishing starter: one run ----------------------------------------------------------------------------------
with diagram("18-starter-flow", "Phishing starter: one run, step by step", direction="TB"):
    s1 = Sentinel("1  Incident created\n(MDO, phish title)")
    s2 = LogicApps("2  Logic App: pick MailMessage\nentities -> messages[]")
    s3 = ExchangeAccess("3  Send approval email\nApprove / Reject, 4 h timeout")
    s4 = Users("4  Approver clicks")
    s5 = FunctionApps("5  Function SoftDeletePhish\nvalidate, dedupe, DryRun?")
    s6 = AppRegistrations("6  Graph remediate\nsoftDelete -> 202 + Location")
    s7 = Sentinel("7  Incident comment\nsummary, or failure + run failed")
    none = Sentinel("No email entities\n-> comment, stop")
    rej = Sentinel("Reject / no answer\n-> comment, nothing deleted")

    s1 >> s2 >> s3 >> s4
    s4 >> Edge(label="Approve") >> s5
    s5 >> Edge(label="DryRun false") >> s6 >> Edge(label="summary") >> s7
    s5 >> Edge(label="DryRun: would delete N", style="dashed") >> s7
    s2 >> Edge(label="none", style="dashed") >> none
    s4 >> Edge(label="Reject / timeout", style="dashed") >> rej


# 19. Threat model: data flow with threats -----------------------------------------------------------------------
# Threat IDs match docs/threat-model.md section 4. Red edges cross the public internet or a Microsoft
# multi-tenant service; green stay private; blue dashed carry a token.
THREAT = {"bgcolor": "#fdecea", "pencolor": "#d13438", "style": "rounded,dashed", "fontsize": "15", "fontname": "Helvetica Bold"}

with diagram("19-threat-model-dfd", "Threat model: data flows, trust boundaries and threat IDs (docs/threat-model.md)"):
    with Cluster("External actors", graph_attr=THREAT):
        attacker = Users("Attacker\nphish sender, malicious\nOAuth app, internet scanner")
        insider = Users("Malicious or careless\ninsider: SOC user,\nrepo contributor")

    with Cluster("B3  Microsoft multi-tenant services", graph_attr=MS):
        sentinel = Sentinel("Sentinel automation\n(AzureSentinel tag)")
        teams = Teams("Teams\napproval card")
        apis = AppRegistrations("Graph, Defender,\nARM")

    with Cluster("B2  GitHub", graph_attr=EXT):
        repo = Github("Repo, releases,\nclients/<client>/")

    with Cluster("B4  Client tenant", graph_attr=TENANT):
        groups = Groups("SOAR-Protected-Identities\nSOAR-Approvers")
        with Cluster("B5  Client SOAR VNet", graph_attr=VNET):
            logic = LogicApps("Logic App\nonly public inbound")
            func = FunctionApps("Responder\nprivate endpoint only")
            data = KeyVaults("Key Vault, storage\n(Durable state, idempotency)")
            runner = VMLinux("Deploy runner")
        audit = LogAnalyticsWorkspaces("SoarAudit_CL\nSentinel workspace")

    attacker >> Edge(label="TM-01 crafted alert\n(entity values)", **PUBLIC) >> sentinel
    attacker >> Edge(label="TM-02 forged trigger\n(scan, replay)", **PUBLIC) >> logic
    sentinel >> Edge(label="SAS trigger", **PUBLIC) >> logic
    logic >> Edge(label="TM-03 MI token\nEasy Auth + code check", **PRIVATE) >> func
    func >> Edge(label="card", constraint="false") >> logic
    logic >> Edge(label="TM-04 card + response") >> teams
    insider >> Edge(label="TM-05 approve own /\nforged approval") >> teams
    func >> Edge(label="TM-06 live re-check", **PRIVATE) >> groups
    func >> Edge(label="TM-07 response actions\n(blast radius)", **TOKEN) >> apis
    func >> Edge(**PRIVATE) >> data
    func >> Edge(label="TM-09 audit row") >> audit
    insider >> Edge(label="TM-10 config or\npipeline change") >> repo
    repo >> Edge(label="TM-11 OIDC deploy", **TOKEN) >> runner
    runner >> Edge(label="deploy", **PRIVATE) >> func
    attacker >> Edge(label="TM-08 exfiltrate\nURLs / state", style="dashed", color="#d13438") >> data


# 20. Threat model: attack paths and the control that stops each -------------------------------------------------
with diagram("20-threat-model-attack-paths", "Threat model: attack paths and the controls in the way", direction="LR"):
    with Cluster("Attacker goal: make the kit act against the tenant", graph_attr=THREAT):
        a1 = Users("A1  Crafted alert names\nthe CEO / a DC")
        a2 = Users("A2  Call the responder\ndirectly")
        a3 = Users("A3  Approve a card\nwithout the right")
        a4 = Users("A4  Flood incidents\n(runaway automation)")
        a5 = Users("A5  Push a config or\npipeline change")

    with Cluster("Controls, in the order an attack meets them", graph_attr=VNET):
        c_valid = Policy("EntityValidator\nformat checks, KQL let-binding")
        c_guard = ConditionalAccess("Guards (fail closed)\nprotected group, roles,\nUPN patterns, device tags")
        c_net = PrivateEndpoints("No public inbound\nprivate endpoint only")
        c_auth = EntraManagedIdentities("Easy Auth + CallerAuthorizer\ntid, appid, oid,\nResponder.Invoke")
        c_appr = Groups("ApprovalValidator\nlive group check,\nno self-approval, 3 rounds")
        c_caps = Policy("Fan-out caps 5/10/20\nidempotency, one\norchestration per incident")
        c_det = Sentinel("Kit detections\nrunaway, protected\ntarget, failures")
        c_gh = GithubActions("main-only environments,\nrequired reviewers,\nschema + placeholder check")
        c_rel = Github("Release-tag infra,\nSHA256SUMS,\nSHA-pinned actions")

    stop = Defender("Action runs only if\nevery control passes,\nor DryRun / Off stops it")

    a1 >> c_valid >> c_guard >> stop
    a2 >> c_net >> c_auth >> stop
    a3 >> c_appr >> stop
    a4 >> c_caps >> c_det >> stop
    a5 >> c_gh >> c_rel >> stop


# 21. Threat model: blast radius of each identity if compromised -------------------------------------------------
with diagram("21-threat-model-blast-radius", "Threat model: what each identity could do if compromised", direction="TB"):
    with Cluster("Highest impact: can change the tenant", graph_attr=THREAT):
        responder = EntraManagedIdentities("id-soar-responder\nrevoke, disable, isolate,\nblock, soft delete\n(per quick win only)")
        admin = EntraPrivlegedIdentityManagement("Client admin (PIM)\nAppRoleAssignment\n.ReadWrite.All while active")
    with Cluster("Medium: can change the SOAR resource group", graph_attr=MSP):
        deploy = AppRegistrations("gh-deploy-<client>\nContributor on rg-soar,\nconditioned RBAC admin\nno secret read")
        msp = AzureLighthouse("MSP engineer (PIM)\nSentinel / Logic App\nContributor, eligible")
    with Cluster("Low: can start or shape a run, not act", graph_attr=RG):
        logic = EntraManagedIdentities("la-soar MI\nResponder.Invoke only")
        teams_acct = Users("svc-soar-teams\npost to SOC channel")
        sas = KeyVaults("Workflow SAS URL\npost a card")

    with Cluster("What limits each one", graph_attr=VNET):
        lim_resp = ConditionalAccess("No inbound internet path,\nguards in every action,\nkill switch, audit, detections")
        lim_admin = EntraPrivlegedIdentityManagement("PIM: MFA, justification,\ntime-bound, logged")
        lim_deploy = GithubActions("Environment reviewers,\nmain only, runner in VNet,\nCA for workload ID (optional)")
        lim_low = Groups("Responder re-checks\neverything; card text is\nnever trusted")

    responder >> lim_resp
    admin >> lim_admin
    msp >> lim_admin
    deploy >> lim_deploy
    [logic, teams_acct, sas] >> lim_low
