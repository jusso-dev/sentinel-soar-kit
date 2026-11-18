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
from diagrams.azure.monitor import ApplicationInsights, LogAnalyticsWorkspaces
from diagrams.azure.networking import (
    DNSZones,
    Firewalls,
    Nat,
    NetworkSecurityGroups,
    PrivateLink,
    RouteTables,
    Subnet,
)
from diagrams.azure.other import DataCollectionRules, PrivateEndpoints
from diagrams.azure.security import Defender, KeyVaults, MicrosoftDefenderForCloud, Sentinel
from diagrams.azure.storage import StorageAccounts, TableStorage
from diagrams.onprem.ci import GithubActions
from diagrams.onprem.vcs import Github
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
            runner = VMLinux("runner\n[soar-deploy, <client>]")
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
