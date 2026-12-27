using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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
using Soar.Core.Playbooks;
using Soar.Core.Security;
using Soar.Core.Workflow;

namespace Soar.Core;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers guards, actions, the decision engine and workflow services. The caller registers the
    /// API clients (<c>Soar.Clients</c>), <see cref="State.IIdempotencyStore"/>, <see cref="State.IActionHistory"/>,
    /// <see cref="State.IRunLimiter"/>, <see cref="State.IAlertLedger"/>, <see cref="IPlaybookSource"/> and <see cref="IAuditSink"/>.
    /// Everything here is transient because it depends on typed HTTP clients, which must not be captured
    /// by singletons. The objects are cheap to build.
    /// </summary>
    public static IServiceCollection AddSoarCore(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(BuildInfo.Unknown);
        services.AddTransient<ActionServices>();

        services.AddTransient<ProtectedIdentityGuard>();
        services.AddTransient<ProtectedDeviceGuard>();
        services.AddTransient<PilotScope>();
        services.AddTransient<AllowlistGuard>();

        services.AddTransient<IResponseAction, RevokeSessionsAction>();
        services.AddTransient<IResponseAction, DisableUserAction>();
        services.AddTransient<IResponseAction, ConfirmCompromisedAction>();
        services.AddTransient<IResponseAction, IsolateDeviceAction>();
        services.AddTransient<IResponseAction, RunAvScanAction>();
        services.AddTransient<IResponseAction, CollectPackageAction>();
        services.AddTransient<IResponseAction, BlockIndicatorAction>();
        services.AddTransient<IResponseAction, SoftDeleteEmailAction>();
        services.AddTransient<IResponseAction, ForcePasswordChangeAction>();
        services.AddTransient<IResponseAction, DeleteInboxRuleAction>();
        services.AddTransient<IResponseAction, RevokeOAuthGrantAction>();
        services.AddTransient<IResponseAction, CloseIncidentAction>();
        services.AddTransient<IResponseAction, NotifyTeamsAction>();

        services.AddTransient<IResponseAction, RestrictAppExecutionAction>();
        services.AddTransient<IResponseAction, QuarantineFileAction>();
        services.AddTransient<IResponseAction, AddIncidentTaskAction>();
        services.AddTransient<IResponseAction, TagIncidentAction>();
        services.AddTransient<IResponseAction, AssignIncidentAction>();
        services.AddTransient<IResponseAction, SetIncidentSeverityAction>();

        services.AddTransient<IEnrichmentSource, ProtectedAccountSource>();
        services.AddTransient<IEnrichmentSource, ThreatIntelEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, UserEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, SignInEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, DeviceEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, FileEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, RelatedIncidentSource>();
        services.AddTransient<IEnrichmentSource, EmailEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, InboxRuleEnrichmentSource>();
        services.AddTransient<IEnrichmentSource, OAuthGrantEnrichmentSource>();
        services.AddTransient<EnrichmentService>();
        services.AddTransient<WeeklyReportService>();
        services.AddTransient<IActionCatalog, ActionCatalog>();

        services.AddTransient<PlaybookPlanner>();
        services.AddTransient<PlaybookLookupRunner>();
        services.AddTransient<JsonPlaybookService>();
        services.AddTransient<UndoPlanner>();
        services.AddTransient<AlertEntityScope>();
        services.AddTransient<DecisionEngine>();
        services.AddTransient<ApprovalValidator>();
        services.AddTransient<CallerAuthorizer>();
        services.AddTransient<WorkflowServices>();
        return services;
    }
}
