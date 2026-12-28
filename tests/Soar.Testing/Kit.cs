using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Soar.Core.Actions;
using Soar.Core.Actions.Devices;
using Soar.Core.Actions.Email;
using Soar.Core.Actions.Indicators;
using Soar.Core.Actions.Users;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Incidents;
using Soar.Core.Actions.Mailbox;
using Soar.Core.Enrichment;
using Soar.Core.Reports;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Decisions;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Core.Workflow;

namespace Soar.Testing;

/// <summary>
/// A fully wired SOAR core over fakes. Tenant layout:
/// alice (ordinary user), bob (ordinary, UPN only in incidents), breakglass01 (in protected group),
/// gadmin (Global Administrator), approver (in approvers group), outsider (not an approver).
/// </summary>
public sealed class Kit
{
    public const string TenantId = "12345678-aaaa-bbbb-cccc-1234567890ab";
    public const string ProtectedGroupId = "0e0e0e0e-1111-2222-3333-444444444444";
    public const string ApproverGroupId = "0a0a0a0a-1111-2222-3333-444444444444";
    public const string LogicAppId = "1a1a1a1a-1111-2222-3333-444444444444";

    public const string AliceId = "aaaaaaaa-1111-2222-3333-444444444444";
    public const string AliceUpn = "alice@contoso.com";
    public const string BobId = "b0b0b0b0-1111-2222-3333-444444444444";
    public const string BobUpn = "bob@contoso.com";
    public const string BreakGlassId = "bbbbbbbb-1111-2222-3333-444444444444";
    public const string BreakGlassUpn = "breakglass01@contoso.com";
    public const string GlobalAdminId = "cccccccc-1111-2222-3333-444444444444";
    public const string GlobalAdminUpn = "gadmin@contoso.com";
    /// <summary>In the protected group only: no protected role, UPN matches no pattern.</summary>
    public const string ServiceAccountId = "5e5e5e5e-1111-2222-3333-444444444444";
    public const string ServiceAccountUpn = "svc-soar-teams@contoso.com";
    public const string ApproverId = "a9a9a9a9-1111-2222-3333-444444444444";
    public const string ApproverUpn = "approver@contoso.com";
    public const string OutsiderUpn = "outsider@contoso.com";

    public const string Workstation = "0123456789abcdef0123456789abcdef01234567";
    public const string DomainController = "fedcba9876543210fedcba9876543210fedcba98";
    public const string TaggedServer = "1111111111111111111111111111111111111111";

    public const string IncidentArmId =
        "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel/providers/Microsoft.SecurityInsights/Incidents/a1b2c3d4-0001-4000-8000-000000000001";

    public Kit(SoarMode mode = SoarMode.Enforce, IAlertLedger? ledger = null)
    {
        Ledger = ledger ?? new InMemoryAlertLedger();
        Options = new TestOptionsMonitor<SoarOptions>(new SoarOptions
        {
            Mode = mode,
            TenantId = TenantId,
            ProtectedIdentities = new ProtectedIdentityOptions
            {
                GroupId = ProtectedGroupId,
                UpnPatterns = ["breakglass*@*", "*-admin@*"],
            },
            ProtectedDevices = new ProtectedDeviceOptions { DeviceGroups = ["Domain Controllers"] },
            Allowlist = new AllowlistOptions
            {
                Domains = ["contoso.com", "microsoft.com"],
                IpRanges = ["10.0.0.0/8", "192.0.2.10"],
                FileHashes = ["389bd7e131f993ad41018c25bfadc86d4e12a12cb631663f31ba53ec00869233"],
            },
            Approvals = new ApprovalOptions { ApproverGroupId = ApproverGroupId },
            Callers = new CallerOptions { AllowedAppIds = [LogicAppId] },
        });

        Directory
            .AddUser(AliceId, AliceUpn)
            .AddUser(BobId, BobUpn)
            .AddUser(BreakGlassId, BreakGlassUpn)
            .AddUser(GlobalAdminId, GlobalAdminUpn)
            .AddUser(ServiceAccountId, ServiceAccountUpn)
            .AddUser(ApproverId, ApproverUpn)
            .AddUser("0b0b0b0b-1111-2222-3333-444444444444", OutsiderUpn)
            .AddToGroup(ProtectedGroupId, BreakGlassId)
            .AddToGroup(ProtectedGroupId, ServiceAccountId)
            .AddToGroup(ApproverGroupId, ApproverId)
            .AddRole(GlobalAdminId, DefaultProtectedRoles.GlobalAdministrator);

        Defender
            .AddMachine(Workstation, "ws-0042.corp.contoso.com")
            .AddMachine(DomainController, "dc01.corp.contoso.com", "Domain Controllers")
            .AddMachine(TaggedServer, "erp01.corp.contoso.com", null, "soar-no-isolate");

        Services = new ActionServices(Options, Idempotency, Audit, Time, new BuildInfo("abc1234"), NullLoggerFactory.Instance, History);
        IdentityGuard = new ProtectedIdentityGuard(Directory, Options, NullLogger<ProtectedIdentityGuard>.Instance);
        DeviceGuard = new ProtectedDeviceGuard(Defender, Options, NullLogger<ProtectedDeviceGuard>.Instance);
        AllowlistGuard = new AllowlistGuard(Options);

        Actions = new ActionCatalog(
        [
            new RevokeSessionsAction(Services, IdentityGuard, Identity),
            new DisableUserAction(Services, IdentityGuard, Identity, Directory),
            new ConfirmCompromisedAction(Services, IdentityGuard, Identity, Directory),
            new IsolateDeviceAction(Services, DeviceGuard, Defender),
            new RunAvScanAction(Services, DeviceGuard, Defender),
            new CollectPackageAction(Services, DeviceGuard, Defender),
            new BlockIndicatorAction(Services, AllowlistGuard, Defender),
            new SoftDeleteEmailAction(Services, Email),
            new ForcePasswordChangeAction(Services, IdentityGuard, Identity),
            new DeleteInboxRuleAction(Services, IdentityGuard, MailboxRules),
            new RevokeOAuthGrantAction(Services, IdentityGuard, OAuthGrants),
            new CloseIncidentAction(Services, Incidents),
            new NotifyTeamsAction(Services, Notifications),
            new RestrictAppExecutionAction(Services, DeviceGuard, Defender),
            new QuarantineFileAction(Services, DeviceGuard, AllowlistGuard, Defender),
            new AddIncidentTaskAction(Services, Incidents),
            new TagIncidentAction(Services, Incidents),
            new AssignIncidentAction(Services, Incidents, Directory),
            new SetIncidentSeverityAction(Services, Incidents),
        ]);

        foreach (var (id, upn) in new[] { (AliceId, AliceUpn), (BobId, BobUpn), (BreakGlassId, BreakGlassUpn), (GlobalAdminId, GlobalAdminUpn) })
        {
            var profile = new Soar.Core.Abstractions.UserProfile(id, upn, upn.Split('@')[0], "Finance", "Analyst", true);
            Profiles.Profiles[id] = profile;
            Profiles.Profiles[upn] = profile;
        }

        Decisions = new DecisionEngine(Options);
        Approvals = new ApprovalValidator(Directory, Options, NullLogger<ApprovalValidator>.Instance);
        Sources =
        [
            new ProtectedAccountSource(IdentityGuard, Options),
            new ThreatIntelEnrichmentSource(ThreatIntel),
            new UserEnrichmentSource(Profiles, Directory, Options, Time),
            new SignInEnrichmentSource(Hunting, Options),
            new DeviceEnrichmentSource(Defender, Options),
            new FileEnrichmentSource(Hunting),
            new RelatedIncidentSource(SentinelLogs, Options),
            new EmailEnrichmentSource(Hunting, ThreatIntel, Options),
            new InboxRuleEnrichmentSource(MailboxRules, Options),
            new OAuthGrantEnrichmentSource(OAuthGrants, Directory, Options),
        ];
        Enrichment = new EnrichmentService(Sources, Options, Time, NullLogger<EnrichmentService>.Instance);
        Planner = new PlaybookPlanner(Options);
        JsonPlaybooks = new JsonPlaybookService(Playbooks, Enrichment, new PlaybookLookupRunner(Hunting, SentinelLogs, NullLogger<PlaybookLookupRunner>.Instance),
            Planner, History, Options, Time, NullLogger<JsonPlaybookService>.Instance);
        Workflow = new WorkflowServices(Decisions, Actions, Enrichment, Incidents, ApprovalRequester, Options, Audit, Time, Services.Build,
            JsonPlaybooks, new UndoPlanner(History, Actions, Ledger, SentinelLogs, Directory, NullLogger<UndoPlanner>.Instance), new AlertEntityScope(SentinelLogs, NullLogger<AlertEntityScope>.Instance),
            new PilotScope(Directory, Defender, Options, NullLogger<PilotScope>.Instance), Idempotency, Ledger,
            NullLogger<WorkflowServices>.Instance);
        Reports = new WeeklyReportService(SentinelLogs, Notifications, Options, Time, NullLogger<WeeklyReportService>.Instance);
    }

    public TestOptionsMonitor<SoarOptions> Options { get; }
    public SoarOptions Config => Options.CurrentValue;
    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero));
    public FakeUserDirectory Directory { get; } = new();
    public FakeIdentityClient Identity { get; } = new();
    public FakeDefenderClient Defender { get; } = new();
    public FakeEmailClient Email { get; } = new();
    public FakeIncidentWriter Incidents { get; } = new();
    public FakeThreatIntel ThreatIntel { get; } = new();
    public FakeUserProfiles Profiles { get; } = new();
    public FakeHunting Hunting { get; } = new();
    public FakeSentinelLogs SentinelLogs { get; } = new();
    public FakeMailboxRules MailboxRules { get; } = new();
    public FakeOAuthGrants OAuthGrants { get; } = new();
    public FakeNotifications Notifications { get; } = new();
    public FakeApprovalRequester ApprovalRequester { get; } = new();
    public IReadOnlyList<IEnrichmentSource> Sources { get; }
    public EnrichmentService Enrichment { get; }
    public WeeklyReportService Reports { get; }
    public InMemoryIdempotencyStore Idempotency { get; } = new();
    public InMemoryActionHistory History { get; } = new();
    public IAlertLedger Ledger { get; }
    public StaticPlaybookSource Playbooks { get; } = new(PlaybookSet.Empty);
    public PlaybookPlanner Planner { get; }
    public JsonPlaybookService JsonPlaybooks { get; }
    public InMemoryAuditSink Audit { get; } = new();
    public ActionServices Services { get; }
    public ProtectedIdentityGuard IdentityGuard { get; }
    public ProtectedDeviceGuard DeviceGuard { get; }
    public AllowlistGuard AllowlistGuard { get; }
    public ActionCatalog Actions { get; }
    public DecisionEngine Decisions { get; }
    public ApprovalValidator Approvals { get; }
    public WorkflowServices Workflow { get; }

    /// <summary>Total number of response API calls made across all fakes.</summary>
    public int ResponseCalls => Identity.Calls.Count + Defender.Calls.Count + Email.Calls.Count
        + MailboxRules.Deleted.Count + OAuthGrants.Deleted.Count + Incidents.Closed.Count;

    /// <summary>Switches a JSON playbook on for this tenant.</summary>
    public PlaybookDefinition Use(string json, SoarMode mode = SoarMode.Enforce)
    {
        var read = PlaybookReader.Read(json);
        var playbook = read.Playbook ?? throw new InvalidOperationException(string.Join(Environment.NewLine, read.Errors));
        Playbooks.Current = new PlaybookSet("0123456789abcdef", [.. Playbooks.Current.Playbooks, new ActivePlaybook(playbook, mode)], []);
        return playbook;
    }

    public static ActionRequest Request(string target, string? approvedBy = null, IReadOnlyDictionary<string, string>? parameters = null) =>
        new(IncidentArmId, target, "test", approvedBy, "corr-1", "test-playbook", parameters);
}
