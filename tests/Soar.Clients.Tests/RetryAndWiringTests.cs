using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Soar.Clients.Defender;
using Soar.Clients.Graph;
using Soar.Clients.Http;
using Soar.Clients.Sentinel;
using Soar.Core;
using Soar.Core.Abstractions;
using Soar.Core.Actions;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Options;
using Soar.Core.State;
using Soar.Core.Workflow;

namespace Soar.Clients.Tests;

public class RetryPolicyTests
{
    [Theory]
    [InlineData("POST", HttpStatusCode.TooManyRequests, true)]
    [InlineData("GET", HttpStatusCode.TooManyRequests, true)]
    [InlineData("GET", HttpStatusCode.ServiceUnavailable, true)]
    [InlineData("GET", HttpStatusCode.InternalServerError, true)]
    [InlineData("GET", HttpStatusCode.RequestTimeout, true)]
    [InlineData("POST", HttpStatusCode.ServiceUnavailable, false)]
    [InlineData("PATCH", HttpStatusCode.InternalServerError, false)]
    [InlineData("PUT", HttpStatusCode.BadGateway, false)]
    [InlineData("GET", HttpStatusCode.NotFound, false)]
    [InlineData("GET", HttpStatusCode.Forbidden, false)]
    [InlineData("GET", HttpStatusCode.OK, false)]
    public void Only_429_or_safe_method_failures_are_retried(string method, HttpStatusCode status, bool expected) =>
        Assert.Equal(expected, RetryPolicy.ShouldRetry(new HttpMethod(method), status, null));

    /// <summary>A hunting query or a group check is a POST, but asking twice changes nothing.</summary>
    [Fact]
    public void A_post_that_only_reads_is_retried_like_a_get()
    {
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Post, HttpStatusCode.ServiceUnavailable, null, readOnly: true));
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Post, null, new HttpRequestException(), readOnly: true));
        Assert.False(RetryPolicy.ShouldRetry(HttpMethod.Post, HttpStatusCode.Forbidden, null, readOnly: true));
    }

    /// <summary>The breaker holds a call back without sending it, so it's as safe to try again as one that got a 429.</summary>
    [Fact]
    public void A_call_that_was_held_back_is_retried_whatever_it_does()
    {
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Post, null, new Polly.CircuitBreaker.BrokenCircuitException()));
        Assert.False(RetryPolicy.IsFailure(HttpStatusCode.TooManyRequests, null));
        Assert.True(RetryPolicy.IsFailure(HttpStatusCode.BadGateway, null));
    }

    /// <summary>A busy incident gets throttled a lot. The library counts that as failing by default, and would then hold back everything.</summary>
    [Fact]
    public async Task Throttling_never_stops_a_call_from_being_made()
    {
        var calls = 0;
        var services = new ServiceCollection();
        services.AddHttpClient("api").ConfigurePrimaryHttpMessageHandler(() => new Throttling(() => Interlocked.Increment(ref calls) % 3 == 0))
            .AddStandardResilienceHandler(RetryPolicy.Configure);
        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        for (var i = 0; i < 300; i++)
        {
            using var response = await client.PostAsync(new Uri("https://api.example/disable"), null);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    private sealed class Throttling(Func<bool> busy) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(busy() ? HttpStatusCode.TooManyRequests : HttpStatusCode.OK) { RequestMessage = request };
            response.Headers.RetryAfter = new(TimeSpan.Zero);
            return Task.FromResult(response);
        }
    }

    [Fact]
    public void Network_errors_retry_only_for_get()
    {
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Get, null, new HttpRequestException()));
        Assert.False(RetryPolicy.ShouldRetry(HttpMethod.Post, null, new HttpRequestException()));
    }
}

public class ServiceWiringTests
{
    [Fact]
    public void Callers_from_the_config_and_from_bicep_are_all_allowed()
    {
        // Bicep adds its callers from index 100 (infra/main.bicep), so it can't replace one from soar.config.json.
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Soar:callers:allowedAppIds:0"] = "from-config",
            ["Soar:Callers:AllowedAppIds:100"] = "logic-app",
            ["Soar:Callers:AllowedAppIds:101"] = "smoke-test",
        }).Build();

        Assert.Equal(["from-config", "logic-app", "smoke-test"], config.GetSection(SoarOptions.SectionName).Get<SoarOptions>()!.Callers.AllowedAppIds);
    }

    [Fact]
    public void Everything_resolves_from_config_alone()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Soar:Mode"] = "ApprovalOnly",
            ["Soar:Actions:IsolateDevice:Enabled"] = "false",
            ["Soar:Clients:SentinelWorkspaceId"] = "99999999-8888-7777-6666-555555555555",
        }).Build();

        var services = new ServiceCollection()
            .AddLogging()
            .Configure<SoarOptions>(config.GetSection(SoarOptions.SectionName))
            .AddSoarCore()
            .AddSoarClients(config);
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        Assert.NotNull(provider.GetRequiredService<WorkflowServices>());
        Assert.NotNull(provider.GetRequiredService<IUserDirectory>());
        Assert.NotNull(provider.GetRequiredService<IThreatIntelLookup>());
        Assert.IsType<InMemoryAuditSink>(provider.GetRequiredService<IAuditSink>());
        Assert.IsType<InMemoryIdempotencyStore>(provider.GetRequiredService<IIdempotencyStore>());
        Assert.IsType<NullApprovalRequester>(provider.GetRequiredService<IApprovalRequester>());
        Assert.Equal(Core.Model.ActionNames.All.Order(), provider.GetServices<IResponseAction>().Select(a => a.Name).Order());
        Assert.NotNull(provider.GetRequiredService<Core.Reports.WeeklyReportService>());
        Assert.NotNull(provider.GetRequiredService<Core.Abstractions.IHuntingClient>());
        Assert.NotNull(provider.GetRequiredService<Core.Abstractions.ISentinelLogsClient>());
        Assert.NotNull(provider.GetRequiredService<Core.Abstractions.IMailboxRuleClient>());
        Assert.NotNull(provider.GetRequiredService<Core.Abstractions.IOAuthGrantClient>());
        Assert.IsType<NullNotificationClient>(provider.GetRequiredService<Core.Abstractions.INotificationClient>());

        // HttpClient's own timeout looks like a cancellation, which the action pipeline lets through without an audit row.
        // The resilience handler has to be the one that gives up.
        var http = provider.GetRequiredService<IHttpClientFactory>();
        Assert.All(
            [nameof(DefenderClient), nameof(GraphIdentityResponseClient), nameof(SentinelIncidentWriter), nameof(ApprovalWorkflowClient), nameof(NotificationWorkflowClient)],
            name => Assert.Equal(Timeout.InfiniteTimeSpan, http.CreateClient(name).Timeout));

        var options = provider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<SoarOptions>>().CurrentValue;
        Assert.Equal(Core.Model.SoarMode.ApprovalOnly, options.Mode);
        Assert.False(options.IsActionEnabled(Core.Model.ActionNames.IsolateDevice));
        Assert.True(options.IsActionEnabled(Core.Model.ActionNames.RunAvScan));
    }

    [Fact]
    public void Managed_identity_is_pinned_when_a_client_id_is_set()
    {
        Assert.IsType<global::Azure.Identity.ManagedIdentityCredential>(ServiceCollectionExtensions.CreateCredential(new ClientOptions { ManagedIdentityClientId = Guid.NewGuid().ToString() }));
        Assert.IsType<global::Azure.Identity.DefaultAzureCredential>(ServiceCollectionExtensions.CreateCredential(new ClientOptions()));
    }
}
