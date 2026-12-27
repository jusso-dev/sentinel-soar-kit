using Azure.Core;
using Azure.Data.Tables;
using Azure.Identity;
using Azure.Monitor.Ingestion;
using Azure.Monitor.Query;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Clients.Azure;
using Soar.Clients.Content;
using Soar.Clients.Defender;
using Soar.Clients.Graph;
using Soar.Clients.Http;
using Soar.Clients.Sentinel;
using Soar.Core.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.State;

namespace Soar.Clients;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the real API clients. Audit and idempotency fall back to in-memory implementations when
    /// their endpoints aren't configured, which is only acceptable for local development.
    /// </summary>
    public static IServiceCollection AddSoarClients(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        services.Configure<ClientOptions>(configuration.GetSection(ClientOptions.SectionName));
        services.AddSingleton<TokenCredential>(sp => CreateCredential(sp.GetRequiredService<IOptions<ClientOptions>>().Value));

        AddApi<GraphUserDirectory>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphIdentityResponseClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphEmailRemediationClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphUserProfileClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphMailboxRuleClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphOAuthGrantClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<GraphHuntingClient>(services, o => o.GraphBaseUrl, o => o.GraphScope);
        AddApi<DefenderClient>(services, o => o.DefenderBaseUrl, o => o.DefenderScope);
        services.AddHttpClient(nameof(SentinelIncidentWriter), (sp, c) => c.BaseAddress = EnsureTrailingSlash(Options(sp).ArmBaseUrl))
            .AddHttpMessageHandler(sp => new BearerTokenHandler(sp.GetRequiredService<TokenCredential>(), Options(sp).ArmScope))
            .AddStandardResilienceHandler(RetryPolicy.Configure);

        // Typed HTTP clients are transient so IHttpClientFactory can rotate handlers; everything that
        // depends on them is registered transient too (see AddSoarCore).
        services.AddTransient<IUserDirectory>(sp => sp.GetRequiredService<GraphUserDirectory>());
        services.AddTransient<IIdentityResponseClient>(sp => sp.GetRequiredService<GraphIdentityResponseClient>());
        services.AddTransient<IEmailRemediationClient>(sp => sp.GetRequiredService<GraphEmailRemediationClient>());
        services.AddTransient<IDefenderClient>(sp => sp.GetRequiredService<DefenderClient>());
        services.AddTransient<IUserProfileClient>(sp => sp.GetRequiredService<GraphUserProfileClient>());
        services.AddTransient<IMailboxRuleClient>(sp => sp.GetRequiredService<GraphMailboxRuleClient>());
        services.AddTransient<IOAuthGrantClient>(sp => sp.GetRequiredService<GraphOAuthGrantClient>());
        services.AddTransient<IHuntingClient>(sp => sp.GetRequiredService<GraphHuntingClient>());
        services.AddTransient<IIncidentWriter>(sp => new SentinelIncidentWriter(
            sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(SentinelIncidentWriter)), Options(sp).SentinelApiVersion));

        services.AddSingleton(sp => new LogsQueryClient(sp.GetRequiredService<TokenCredential>()));
        services.AddSingleton<IThreatIntelLookup>(sp =>
        {
            var o = Options(sp);
            return new ThreatIntelLookup(sp.GetRequiredService<LogsQueryClient>(), o.SentinelWorkspaceId, o.ThreatIntelLookback);
        });
        services.AddSingleton<ISentinelLogsClient>(sp => new LogAnalyticsClient(sp.GetRequiredService<LogsQueryClient>(), Options(sp).SentinelWorkspaceId));

        services.AddSingleton<IAuditSink>(sp =>
        {
            var o = Options(sp);
            if (o.AuditEndpoint is null || string.IsNullOrEmpty(o.AuditRuleId))
            {
                Warn(sp, "Soar:Clients:AuditEndpoint or AuditRuleId not set; audit rows are kept in memory only.");
                return new InMemoryAuditSink();
            }

            return new LogsIngestionAuditSink(new LogsIngestionClient(o.AuditEndpoint, sp.GetRequiredService<TokenCredential>()), o.AuditRuleId, o.AuditStreamName);
        });

        services.AddSingleton(sp => new StateTable(sp));
        services.AddSingleton<IIdempotencyStore>(sp => sp.GetRequiredService<StateTable>().Client is { } table
            ? new TableIdempotencyStore(table) : new InMemoryIdempotencyStore());
        services.AddSingleton<IAlertLedger>(sp => sp.GetRequiredService<StateTable>().Client is { } table
            ? new TableAlertLedger(table) : new InMemoryAlertLedger());
        services.AddSingleton<InMemoryActionHistory>();
        services.AddSingleton<IActionHistory>(sp => sp.GetRequiredService<StateTable>().Client is { } table
            ? new TableActionHistory(table) : sp.GetRequiredService<InMemoryActionHistory>());
        services.AddSingleton<IRunLimiter>(sp => sp.GetRequiredService<StateTable>().Client is { } table
            ? new TableActionHistory(table) : sp.GetRequiredService<InMemoryActionHistory>());

        services.AddHttpClient(nameof(BlobPlaybookSource))
            .AddHttpMessageHandler(sp => new BearerTokenHandler(sp.GetRequiredService<TokenCredential>(), Options(sp).StorageScope))
            .AddStandardResilienceHandler(o =>
            {
                RetryPolicy.Configure(o);
                // On the path of an incoming incident, so give up well before the Logic App does. The last good copy covers it.
                o.AttemptTimeout.Timeout = TimeSpan.FromSeconds(8);
                o.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(30);
                o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(30);
            });
        services.AddSingleton<IPlaybookSource>(sp =>
        {
            var o = Options(sp);
            if (o.PlaybookBundleUrl is null)
            {
                Warn(sp, "Soar:Clients:PlaybookBundleUrl not set; no JSON playbooks run.");
                return new StaticPlaybookSource(PlaybookSet.Empty);
            }

            return new BlobPlaybookSource(() => sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(BlobPlaybookSource)), o.PlaybookBundleUrl,
                sp.GetRequiredService<IOptions<SoarOptions>>().Value.TenantId, o.PlaybookRefresh, sp.GetRequiredService<TimeProvider>(),
                sp.GetRequiredService<ILogger<BlobPlaybookSource>>());
        });

        services.AddHttpClient(nameof(ApprovalWorkflowClient)).AddStandardResilienceHandler(RetryPolicy.Configure);
        services.AddTransient<IApprovalRequester>(sp =>
        {
            var o = Options(sp);
            if (o.ApprovalWorkflowUrl is null)
            {
                Warn(sp, "Soar:Clients:ApprovalWorkflowUrl not set; approval cards won't be posted.");
                return new NullApprovalRequester();
            }

            return new ApprovalWorkflowClient(
                sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(ApprovalWorkflowClient)), o.ApprovalWorkflowUrl);
        });

        services.AddHttpClient(nameof(NotificationWorkflowClient)).AddStandardResilienceHandler(RetryPolicy.Configure);
        services.AddTransient<INotificationClient>(sp =>
        {
            var o = Options(sp);
            if (o.PostCardWorkflowUrl is null)
            {
                Warn(sp, "Soar:Clients:PostCardWorkflowUrl not set; notify and report cards won't be posted.");
                return new NullNotificationClient();
            }

            return new NotificationWorkflowClient(sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(NotificationWorkflowClient)), o.PostCardWorkflowUrl);
        });

        return services;
    }

    /// <summary>
    /// In Azure, pin to the user-assigned managed identity so the credential can't silently fall back to
    /// another one (DESIGN.md 11.1). Locally, use the developer's sign-in.
    /// </summary>
    public static TokenCredential CreateCredential(ClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return string.IsNullOrEmpty(options.ManagedIdentityClientId)
            ? new DefaultAzureCredential(new DefaultAzureCredentialOptions { ExcludeManagedIdentityCredential = true })
            : new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(options.ManagedIdentityClientId));
    }

    private static void AddApi<TClient>(IServiceCollection services, Func<ClientOptions, Uri> baseUrl, Func<ClientOptions, string> scope)
        where TClient : class
    {
        services.AddHttpClient<TClient>((sp, c) => c.BaseAddress = EnsureTrailingSlash(baseUrl(Options(sp))))
            .AddHttpMessageHandler(sp => new BearerTokenHandler(sp.GetRequiredService<TokenCredential>(), scope(Options(sp))))
            .AddStandardResilienceHandler(RetryPolicy.Configure);
    }

    internal static Uri EnsureTrailingSlash(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
    }

    /// <summary>One shared client for the state table, or null locally, where state stays in memory.</summary>
    private sealed class StateTable
    {
        public StateTable(IServiceProvider sp)
        {
            var o = Options(sp);
            if (o.StateTableEndpoint is null)
            {
                Warn(sp, "Soar:Clients:StateTableEndpoint not set; idempotency, undo records, run counts and the alert ledger are in memory only.");
                return;
            }

            Client = new TableClient(o.StateTableEndpoint, o.IdempotencyTableName, sp.GetRequiredService<TokenCredential>());
            Client.CreateIfNotExists();
        }

        public TableClient? Client { get; }
    }

    private static ClientOptions Options(IServiceProvider sp) => sp.GetRequiredService<IOptions<ClientOptions>>().Value;

    private static void Warn(IServiceProvider sp, string message) =>
        sp.GetRequiredService<ILoggerFactory>().CreateLogger("Soar.Clients").LogWarning("{Message}", message);
}
