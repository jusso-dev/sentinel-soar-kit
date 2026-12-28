using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Azure;
using Azure.Data.Tables;
using Azure.Monitor.Ingestion;
using Azure.Monitor.Query;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Polly;
using Polly.Retry;
using Polly.Timeout;
using Soar.Clients.Azure;
using Soar.Clients.Content;
using Soar.Clients.Defender;
using Soar.Clients.Graph;
using Soar.Clients.Http;
using Soar.Clients.Sentinel;
using Soar.Core;
using Soar.Core.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Clients.Tests;

public class HttpHardeningAndCoverageTests
{
    private const string GraphBase = "https://graph.microsoft.com/v1.0/";

    private sealed class ProbeApiClient(HttpClient http) : JsonApiClient(http, "Probe")
    {
        public Task<JsonNode?> CallGetAsync(string path, CancellationToken ct = default) => GetAsync(path, ct);
        public string? CallNextLink(JsonNode? page) => NextLink(page);
        public static string CallSegment(string value) => Segment(value);
        public static string CallODataString(string value) => ODataString(value);
    }

    [Fact]
    public void ApiException_constructors_and_truncation_preserve_valid_utf16()
    {
        var empty = new ApiException();
        Assert.Equal((HttpStatusCode)0, empty.StatusCode);

        var withInner = new ApiException("boom", new InvalidOperationException("cause"));
        Assert.Equal("boom", withInner.Message);
        Assert.IsType<InvalidOperationException>(withInner.InnerException);

        var nullBody = new ApiException(HttpStatusCode.BadGateway, "API", null!);
        Assert.EndsWith(": ", nullBody.Message, StringComparison.Ordinal);

        var exact = new ApiException(HttpStatusCode.BadGateway, "API", new string('a', 500));
        Assert.DoesNotContain("…", exact.Message, StringComparison.Ordinal);

        var over = new ApiException(HttpStatusCode.BadGateway, "API", new string('a', 501));
        Assert.EndsWith(new string('a', 500) + "…", over.Message, StringComparison.Ordinal);

        // Emoji (surrogate pair) starting at index 499 must not leave a lone high surrogate before the ellipsis.
        var surrogateBoundary = new ApiException(HttpStatusCode.BadGateway, "API", new string('a', 499) + "\U0001F600");
        Assert.EndsWith(new string('a', 499) + "…", surrogateBoundary.Message, StringComparison.Ordinal);
        Assert.False(char.IsHighSurrogate(surrogateBoundary.Message[^2]));
    }

    [Theory]
    [InlineData("https://user:pass@graph.microsoft.com/v1.0/users?$skiptoken=x")]
    [InlineData("https://graph.microsoft.com/beta/users?$skiptoken=x")]
    [InlineData("https://graph.microsoft.com/v1.0/../beta/users?$skiptoken=x")]
    [InlineData("https://graph.microsoft.com/v1.0/%2e%2e/beta/users?$skiptoken=x")]
    [InlineData("https://graph.microsoft.com/v1.00/users?$skiptoken=x")]
    public void NextLink_refuses_userinfo_and_base_path_escapes(string link)
    {
        var client = new ProbeApiClient(new StubHandler().Client(GraphBase));
        var page = new JsonObject { ["@odata.nextLink"] = link };
        Assert.Throws<ApiException>(() => client.CallNextLink(page));
    }

    [Fact]
    public void NextLink_refuses_malformed_or_blank_links_and_strips_fragments()
    {
        var client = new ProbeApiClient(new StubHandler().Client(GraphBase));
        Assert.Null(client.CallNextLink(null));
        Assert.Null(client.CallNextLink(new JsonObject()));
        Assert.Throws<ApiException>(() => client.CallNextLink(new JsonArray()));
        Assert.Throws<ApiException>(() => client.CallNextLink(new JsonObject { ["@odata.nextLink"] = "   " }));
        Assert.Throws<ApiException>(() => client.CallNextLink(new JsonObject { ["@odata.nextLink"] = 123 }));

        var withFragment = client.CallNextLink(new JsonObject { ["@odata.nextLink"] = $"{GraphBase}users?$skiptoken=a#page1" });
        Assert.Equal("users?$skiptoken=a", withFragment);

        var noTrailingSlashClient = new ProbeApiClient(new StubHandler().Client("https://graph.microsoft.com/v1.0"));
        Assert.Equal("users?$skiptoken=b", noTrailingSlashClient.CallNextLink(new JsonObject { ["@odata.nextLink"] = "https://graph.microsoft.com/users?$skiptoken=b" }));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    public void Segment_rejects_blank_and_dot_traversal_segments(string segment) =>
        Assert.Throws<ArgumentException>(() => ProbeApiClient.CallSegment(segment));

    [Fact]
    public void ODataString_rejects_null() =>
        Assert.Throws<ArgumentNullException>(() => ProbeApiClient.CallODataString(null!));

    [Fact]
    public async Task ReadJson_returns_null_for_empty_body_and_error_snippet_is_bounded()
    {
        var stub = new StubHandler()
            .Respond(HttpStatusCode.OK, "   ")
            .Respond(HttpStatusCode.InternalServerError, new string('z', 200_000));
        var client = new ProbeApiClient(stub.Client(GraphBase));

        Assert.Null(await client.CallGetAsync("empty"));

        var ex = await Assert.ThrowsAsync<ApiException>(() => client.CallGetAsync("huge-error"));
        Assert.Equal(HttpStatusCode.InternalServerError, ex.StatusCode);
        Assert.True(ex.Message.Length < 600);
        Assert.EndsWith("…", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RetryPolicy_configure_and_should_handle_cover_safe_unsafe_readonly_and_timeouts()
    {
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Head, HttpStatusCode.ServiceUnavailable, null));
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Get, null, new TimeoutException()));
        Assert.True(RetryPolicy.ShouldRetry(HttpMethod.Get, null, new TimeoutRejectedException()));
        Assert.Throws<ArgumentNullException>(() => RetryPolicy.ShouldRetry(null!, HttpStatusCode.OK, null));

        var options = new HttpStandardResilienceOptions();
        RetryPolicy.Configure(options);

        Assert.Equal(TimeSpan.FromSeconds(60), options.AttemptTimeout.Timeout);
        Assert.Equal(TimeSpan.FromMinutes(3), options.TotalRequestTimeout.Timeout);
        Assert.Equal(TimeSpan.FromMinutes(2), options.CircuitBreaker.SamplingDuration);
        Assert.Equal(4, options.Retry.MaxRetryAttempts);
        Assert.True(options.Retry.UseJitter);
        Assert.True(options.Retry.ShouldRetryAfterHeader);

        var ctx = ResilienceContextPool.Shared.Get();
        try
        {
            // Result has a GET request -> 503 retries.
            var getResp = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://example.test/") };
            Assert.True(await options.Retry.ShouldHandle(new RetryPredicateArguments<HttpResponseMessage>(ctx, Outcome.FromResult(getResp), 0)));

            // Result has a read-only POST request -> 503 retries.
            var roPost = new HttpRequestMessage(HttpMethod.Post, "https://example.test/");
            roPost.Options.Set(RetryPolicy.ReadOnly, true);
            var roResp = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { RequestMessage = roPost };
            Assert.True(await options.Retry.ShouldHandle(new RetryPredicateArguments<HttpResponseMessage>(ctx, Outcome.FromResult(roResp), 0)));

            // Exception with no request on context -> defaults to POST (unsafe) so network error is not retried.
            Assert.False(await options.Retry.ShouldHandle(new RetryPredicateArguments<HttpResponseMessage>(ctx, Outcome.FromException<HttpResponseMessage>(new HttpRequestException()), 0)));

            // Exception with GET request stored on ResilienceContext -> retried.
            ctx.SetRequestMessage(new HttpRequestMessage(HttpMethod.Get, "https://example.test/"));
            Assert.True(await options.Retry.ShouldHandle(new RetryPredicateArguments<HttpResponseMessage>(ctx, Outcome.FromException<HttpResponseMessage>(new HttpRequestException()), 0)));
        }
        finally
        {
            ResilienceContextPool.Shared.Return(ctx);
        }
    }
}

public class GraphAndDefenderCoverageTests
{
    private const string GraphBase = "https://graph.microsoft.com/v1.0/";
    private const string DefenderBase = "https://api.security.microsoft.com/api/";
    private readonly StubHandler _stub = new();

    [Fact]
    public async Task GraphUserDirectory_rejects_traversal_and_skips_schedules_without_a_principal()
    {
        var dir = new GraphUserDirectory(_stub.Client(GraphBase));

        await Assert.ThrowsAsync<ArgumentException>(() => dir.GetUserAsync("..", default));

        _stub.Respond(HttpStatusCode.OK, """{"value":[{"roleTemplateId":"r1"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"roleDefinitionId":"r2","principalId":null},{"roleDefinitionId":"r3","principalId":"u1"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":["grp1"]}""");
        Assert.Equal(["r1", "r3"], (await dir.GetDirectoryRoleTemplateIdsAsync("u1", default)).Order());
    }

    // The protected identity guard refuses an action only when these reads throw. A malformed reply read as "not a
    // member" or "no roles" would let the kit act on a protected account.
    [Theory]
    [InlineData("""{"value":"not-an-array"}""")]
    [InlineData("""{"value":[123]}""")]
    [InlineData("""{"value":null}""")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("")]
    public async Task GraphUserDirectory_fails_closed_on_malformed_membership_and_role_replies(string body)
    {
        var dir = new GraphUserDirectory(_stub.Client(GraphBase));

        _stub.Respond(HttpStatusCode.OK, body);
        await Assert.ThrowsAsync<ApiException>(() => dir.IsMemberOfGroupAsync("u1", "g1", default));

        _stub.Respond(HttpStatusCode.OK, body);
        await Assert.ThrowsAsync<ApiException>(() => dir.GetDirectoryRoleTemplateIdsAsync("u1", default));

        _stub.Respond(HttpStatusCode.OK, """{"value":[]}""").Respond(HttpStatusCode.OK, body);
        await Assert.ThrowsAsync<ApiException>(() => dir.GetDirectoryRoleTemplateIdsAsync("u1", default));
    }

    // disable-user skips an account that is already disabled, so "don't know" must not read as disabled.
    [Theory]
    [InlineData("""{"id":"   ","accountEnabled":true}""")]
    [InlineData("""{"id":"u1","userPrincipalName":"a@contoso.com"}""")]
    [InlineData("""{"id":"u1","userPrincipalName":"a@contoso.com","accountEnabled":null}""")]
    [InlineData("""{"id":"u1","userPrincipalName":"a@contoso.com","accountEnabled":"true"}""")]
    [InlineData("[]")]
    public async Task GraphUserDirectory_refuses_a_user_without_an_id_or_enabled_state(string body)
    {
        _stub.Respond(HttpStatusCode.OK, body);
        await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(GraphBase)).GetUserAsync("u1", default));
    }

    [Fact]
    public async Task GraphIdentityResponse_and_EmailRemediation_cover_remaining_actions_and_guards()
    {
        var identity = new GraphIdentityResponseClient(_stub.Client(GraphBase));
        await Assert.ThrowsAsync<ArgumentException>(() => identity.ConfirmCompromisedAsync(" ", default));
        await Assert.ThrowsAsync<ArgumentException>(() => identity.DismissRiskAsync("", default));

        var email = new GraphEmailRemediationClient(_stub.Client(GraphBase));
        await Assert.ThrowsAsync<ArgumentException>(() => email.RemediateAsync(" ", ["a@contoso.com"], EmailRemediationAction.SoftDelete, "n", "d", default));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => email.RemediateAsync("m1", ["a@contoso.com"], (EmailRemediationAction)99, "n", "d", default));

        _stub.Respond(HttpStatusCode.Accepted);
        Assert.Null(await email.RemediateAsync("m1", ["a@contoso.com"], EmailRemediationAction.MoveToInbox, "n", "d", default));
        Assert.Equal("moveToInbox", (string?)JsonNode.Parse(_stub.Requests[0].Body!)!["action"]);
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, """{"riskState":"confirmedCompromised"}""", true)]
    [InlineData(HttpStatusCode.OK, """{"riskState":"atRisk"}""", false)]
    [InlineData(HttpStatusCode.OK, """{"riskState":"dismissed"}""", false)]
    [InlineData(HttpStatusCode.NotFound, "{}", false)]
    [InlineData(HttpStatusCode.OK, "{}", null)]
    [InlineData(HttpStatusCode.Forbidden, "{}", null)]
    public async Task Whether_a_user_is_confirmed_compromised_is_never_guessed(HttpStatusCode status, string body, bool? expected)
    {
        _stub.Respond(status, body);
        var ask = new GraphIdentityResponseClient(_stub.Client(GraphBase)).IsConfirmedCompromisedAsync("u1", default);
        if (expected is { } answer)
        {
            Assert.Equal(answer, await ask);
        }
        else
        {
            await Assert.ThrowsAsync<ApiException>(() => ask);
        }

        Assert.Equal($"{GraphBase}identityProtection/riskyUsers/u1?$select=riskState", _stub.Requests[0].Url);
    }

    [Fact]
    public async Task GraphHuntingClient_validates_inputs_and_handles_malformed_results()
    {
        var hunting = new GraphHuntingClient(_stub.Client(GraphBase));
        await Assert.ThrowsAsync<ArgumentException>(() => hunting.QueryAsync(" ", TimeSpan.FromHours(1), default));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => hunting.QueryAsync("EmailEvents | take 1", TimeSpan.Zero, default));

        _stub.Respond(HttpStatusCode.OK, """{"results":[]}""").Respond(HttpStatusCode.OK, """{"results":"bad"}""");
        Assert.Empty(await hunting.QueryAsync("EmailEvents | take 1", TimeSpan.FromHours(1), default));
        await Assert.ThrowsAsync<ApiException>(() => hunting.QueryAsync("EmailEvents | take 1", TimeSpan.FromHours(1), default));
    }

    [Fact]
    public async Task GraphMailboxRuleClient_covers_folder_lookup_404_and_malformed_shapes()
    {
        var client = new GraphMailboxRuleClient(_stub.Client(GraphBase));
        _stub.Respond(HttpStatusCode.OK, """{"displayName":"Archive"}""")
            .Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.OK, """{"value":"bad"}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":"r1","isEnabled":true,"actions":{"delete":"no"}}]}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":"r1","displayName":null,"conditions":{"subjectContains":[null,"ok"],"fromAddresses":["bad",{},{"emailAddress":{"address":"a@contoso.com"}}]},"actions":{"forwardTo":[null,{"emailAddress":{"address":"b@contoso.com"}}]}}]}""");

        Assert.Equal("Archive", await client.GetFolderNameAsync("u1", "f1", default));
        Assert.Null(await client.GetFolderNameAsync("u1", "missing", default));
        // No mailbox isn't the same as no rules.
        await Assert.ThrowsAsync<ApiException>(() => client.ListInboxRulesAsync("u1", default));
        await Assert.ThrowsAsync<ApiException>(() => client.ListInboxRulesAsync("u1", default));
        await Assert.ThrowsAsync<ApiException>(() => client.ListInboxRulesAsync("u1", default));

        var rule = Assert.Single(await client.ListInboxRulesAsync("u1", default));
        Assert.Equal(("", false, false), (rule.DisplayName, rule.IsEnabled, rule.Delete));
        Assert.Equal(["ok"], rule.SubjectContains);
        Assert.Equal(["a@contoso.com"], rule.FromAddresses);
        Assert.Equal(["b@contoso.com"], rule.ForwardTo);
    }

    [Fact]
    public async Task GraphOAuthGrantClient_covers_404_verified_publisher_create_and_guards()
    {
        var client = new GraphOAuthGrantClient(_stub.Client(GraphBase));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetServicePrincipalByAppIdAsync(" ", default));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ListGrantsForClientAsync("", default));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.CreateGrantAsync(null!, default));

        _stub.Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.OK, """{"id":"sp1","appId":"app1","displayName":"Verified","publisherName":"Fallback","verifiedPublisher":{"displayName":"Contoso","verifiedPublisherId":"mpn-1"}}""")
            .Respond(HttpStatusCode.OK, """{"id":"   "}""")
            .Respond(HttpStatusCode.Created, """{"id":"grant-9"}""")
            .Respond(HttpStatusCode.Created, """{"id":""}""");

        Assert.Null(await client.GetServicePrincipalByAppIdAsync("missing", default));

        var sp = await client.GetServicePrincipalByAppIdAsync("app1", default);
        Assert.Equal(new ServicePrincipalInfo("sp1", "app1", "Verified", "Contoso", true), sp);

        await Assert.ThrowsAsync<ApiException>(() => client.GetServicePrincipalByAppIdAsync("bad", default));

        var grant = new OAuthGrant("old", "sp1", "Principal", "u1", "r1", "Mail.Read");
        Assert.Equal("grant-9", await client.CreateGrantAsync(grant, default));
        var createReq = _stub.Requests[^1];
        Assert.Equal((HttpMethod.Post, $"{GraphBase}oauth2PermissionGrants"), (createReq.Method, createReq.Url));
        Assert.Equal("Mail.Read", (string?)JsonNode.Parse(createReq.Body!)!["scope"]);

        await Assert.ThrowsAsync<ApiException>(() => client.CreateGrantAsync(grant, default));
    }

    [Fact]
    public async Task GraphUserProfileClient_covers_profile_404_missing_id_and_risk_level()
    {
        var client = new GraphUserProfileClient(_stub.Client(GraphBase));
        _stub.Respond(HttpStatusCode.OK, """{"id":"u1","userPrincipalName":"a@contoso.com","displayName":"Alice","department":"Finance","jobTitle":"Analyst","accountEnabled":true}""")
            .Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.OK, """{"id":" "}""")
            .Respond(HttpStatusCode.OK, """{"riskLevel":"high"}""")
            .Respond(HttpStatusCode.OK, "{}")
            .Respond(HttpStatusCode.OK, """{"riskLevel":123}""");

        var profile = await client.GetProfileAsync("a@contoso.com", default);
        Assert.Equal(new UserProfile("u1", "a@contoso.com", "Alice", "Finance", "Analyst", true), profile);
        Assert.Null(await client.GetProfileAsync("missing@contoso.com", default));
        await Assert.ThrowsAsync<ApiException>(() => client.GetProfileAsync("bad@contoso.com", default));

        Assert.Equal("high", await client.GetRiskLevelAsync("u1", default));
        Assert.Null(await client.GetRiskLevelAsync("u1", default));
        await Assert.ThrowsAsync<ApiException>(() => client.GetRiskLevelAsync("u1", default));
    }

    [Fact]
    public async Task DefenderClient_covers_404_unisolate_package_indicators_and_fail_closed_shapes()
    {
        var client = new DefenderClient(_stub.Client(DefenderBase));
        _stub.Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.OK, "[]")
            .Respond(HttpStatusCode.Created, """{"id":"ma-2","status":"Pending"}""")
            .Respond(HttpStatusCode.Created, """{"id":"ma-3"}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":42,"action":"Block","title":"Bad IP"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"id":"i2"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":[]}""")
            .Respond(HttpStatusCode.OK, """{"value":["not-an-object"]}""")
            .Respond(HttpStatusCode.OK, """{"id":"ind-1"}""")
            .Respond(HttpStatusCode.OK, """{"id":{}}""");

        Assert.Null(await client.GetMachineAsync("missing", default));
        await Assert.ThrowsAsync<ApiException>(() => client.GetMachineAsync("m1", default));

        Assert.Equal(new MachineActionResult("ma-2", "Pending"), await client.UnisolateAsync("m1", "done", default));
        Assert.Equal(new MachineActionResult("ma-3", "Unknown"), await client.CollectInvestigationPackageAsync("m1", "evidence", default));

        Assert.Equal(new ExistingIndicator("42", "Block", "Bad IP"), await client.FindIndicatorAsync(IndicatorType.IpAddress, "1.2.3.4", default));
        Assert.Equal(new ExistingIndicator("i2", "unknown", null), await client.FindIndicatorAsync(IndicatorType.DomainName, "evil.example", default));
        Assert.Null(await client.FindIndicatorAsync(IndicatorType.DomainName, "clean.example", default));
        await Assert.ThrowsAsync<ApiException>(() => client.FindIndicatorAsync(IndicatorType.DomainName, "odd.example", default));

        var sub = new IndicatorSubmission(IndicatorType.IpAddress, "1.2.3.4", "t", "d", DateTimeOffset.UtcNow.AddDays(1), Remediate: false);
        Assert.Equal("ind-1", await client.SubmitIndicatorAsync(sub, default));
        Assert.Equal("Block", (string?)JsonNode.Parse(_stub.Requests[^1].Body!)!["action"]);

        await Assert.ThrowsAsync<ApiException>(() => client.SubmitIndicatorAsync(sub, default));
    }
}

public class SentinelAndWorkflowCoverageTests
{
    private const string ArmBase = "https://management.azure.com/";
    private readonly StubHandler _stub = new();
    private SentinelIncidentWriter Writer => new(_stub.Client(ArmBase), "2025-09-01");

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("/")]
    [InlineData("/subscriptions/s/Incidents/1?api-version=old")]
    [InlineData("/subscriptions/s/Incidents/1#frag")]
    [InlineData("/subscriptions/s/../other")]
    [InlineData("/subscriptions/s/%2e%2e/other")]
    [InlineData("/subscriptions/s\\other")]
    public async Task IncidentWriter_rejects_malformed_or_traversing_arm_ids(string armId) =>
        await Assert.ThrowsAsync<ArgumentException>(() => Writer.AddCommentAsync(armId, "hi", default));

    [Fact]
    public async Task IncidentWriter_covers_no_op_severity_remove_nulls_truncation_and_malformed_json()
    {
        _stub.Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"severity":"High","status":"New"}}""")
            .Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"title":"t","severity":"Low","status":"New","description":null,"labels":null}}""")
            .Respond(HttpStatusCode.OK, "{}")
            .Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"title":"t","severity":"Low","status":"New","additionalData":{"alertsCount":1}}}""")
            .Respond(HttpStatusCode.OK, "{}")
            .Respond(HttpStatusCode.OK, "[]")
            .Respond(HttpStatusCode.OK, """{"properties":"not-an-object"}""")
            .Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"title":"t","severity":"Low","status":"New","labels":"bad"}}""");

        // Same severity -> no PUT.
        await Writer.SetSeverityAsync(Kit.IncidentArmId, IncidentSeverity.High, default);
        Assert.Single(_stub.Requests);

        // Null description stripped; null labels handled; blank labels skipped.
        await Writer.AddLabelsAsync(Kit.IncidentArmId, [" ", "soar-tagged"], default);
        var putBody = JsonNode.Parse(_stub.Requests[^1].Body!)!;
        Assert.Null(putBody["properties"]!["description"]);
        Assert.Equal("soar-tagged", (string?)putBody["properties"]!["labels"]![0]!["labelName"]);

        // Surrogate pair straddling 1000-char classificationComment boundary is not split.
        var longComment = new string('c', 999) + "\U0001F600";
        await Writer.CloseAsync(Kit.IncidentArmId, IncidentClassification.BenignPositive, longComment, new AssessedIncident(1, IncidentSeverity.Low), default);
        Assert.Equal(new string('c', 999), (string?)JsonNode.Parse(_stub.Requests[^1].Body!)!["properties"]!["classificationComment"]);

        await Assert.ThrowsAsync<ApiException>(() => Writer.SetSeverityAsync(Kit.IncidentArmId, IncidentSeverity.Medium, default));
        await Assert.ThrowsAsync<ApiException>(() => Writer.SetSeverityAsync(Kit.IncidentArmId, IncidentSeverity.Medium, default));

        // Labels that can't be read are never written over.
        await Assert.ThrowsAsync<ApiException>(() => Writer.AddLabelsAsync(Kit.IncidentArmId, ["soar-tagged"], default));
    }

    [Fact]
    public async Task LogAnalyticsClient_covers_to_node_and_blank_query_guard()
    {
        Assert.Null(LogAnalyticsClient.ToNode(null));
        var now = new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero);
        Assert.Equal(now, LogAnalyticsClient.ToNode(now)!.GetValue<DateTimeOffset>());
        Assert.Equal(42, LogAnalyticsClient.ToNode(42)!.GetValue<int>());

        var logs = Substitute.For<LogsQueryClient>();
        var client = new LogAnalyticsClient(logs, "ws");
        await Assert.ThrowsAsync<ArgumentException>(() => client.QueryAsync(" ", TimeSpan.FromHours(1), default));
    }

    [Fact]
    public async Task ThreatIntelLookup_matches_case_insensitively_filters_blanks_and_looks_up_every_value()
    {
        var logs = Substitute.For<LogsQueryClient>();
        var queries = new List<string>();
        logs.QueryWorkspaceAsync<string>("ws", Arg.Do<string>(queries.Add), Arg.Any<QueryTimeRange>(), Arg.Any<LogsQueryOptions?>(), Arg.Any<CancellationToken>())
            .Returns(
                _ => Response.FromValue<IReadOnlyList<string>>(["EVIL.EXAMPLE"], Substitute.For<Response>()),
                _ => Response.FromValue<IReadOnlyList<string>>(["1.2.3.4"], Substitute.For<Response>()));

        var lookup = new ThreatIntelLookup(logs, "ws", TimeSpan.FromDays(30));

        // Empty and blank-only inputs return empty without querying Log Analytics.
        Assert.Empty(await lookup.FindMatchesAsync([], default));
        Assert.Empty(await lookup.FindMatchesAsync(["", "   "], default));
        Assert.Empty(queries);

        // The last value is past one query's worth. Left out, it would look like no match.
        var many = Enumerable.Range(0, ThreatIntelLookup.BatchSize + 25).Select(i => $"host-{i}.example").Prepend("evil.example").Prepend("EVIL.EXAMPLE").Append("1.2.3.4").ToArray();
        var matches = await lookup.FindMatchesAsync(many, default);
        Assert.Equal(["1.2.3.4", "evil.example"], matches.Select(m => m.ToLowerInvariant()).Order(StringComparer.Ordinal));
        Assert.Equal(2, queries.Count);
        Assert.Contains("host-0.example", queries[0], StringComparison.Ordinal);
        Assert.Contains("1.2.3.4", queries[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Workflow_null_clients_and_timeout_overflow_clamping_work()
    {
        await new NullApprovalRequester().RequestAsync(
            new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.Low, [], [], TimeSpan.FromMinutes(1), "c"),
            new JsonObject(),
            default);
        await new NullNotificationClient().PostCardAsync(new JsonObject(), false, null, default);

        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        var approval = new ApprovalWorkflowClient(new HttpClient(stub), new Uri("https://la.example/approval?sig=SECRET"));
        await Assert.ThrowsAsync<ArgumentNullException>(() => approval.RequestAsync(
            new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.Low, [], [], TimeSpan.FromMinutes(1), "c"),
            null!,
            default));

        var huge = new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.High, [], [], TimeSpan.MaxValue, "c");
        await approval.RequestAsync(huge, new JsonObject(), default);
        Assert.Equal(int.MaxValue, (int)JsonNode.Parse(stub.Requests[0].Body!)!["timeoutMinutes"]!);

        var notify = new NotificationWorkflowClient(new HttpClient(stub), new Uri("https://la.example/notify?sig=SECRET"));
        await Assert.ThrowsAsync<ArgumentNullException>(() => notify.PostCardAsync(null!, false, null, default));
    }
}

public sealed class BlobPlaybookSourceCoverageTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero));
    private readonly List<BlobPlaybookSource> _sources = [];

    private BlobPlaybookSource Create(HttpMessageHandler handler)
    {
        var source = new BlobPlaybookSource(
            () => new HttpClient(handler, disposeHandler: false),
            new Uri("https://st.blob.core.windows.net/soar-content/playbooks.json"),
            Kit.TenantId,
            TimeSpan.FromMinutes(1),
            _time,
            NullLogger<BlobPlaybookSource>.Instance);
        _sources.Add(source);
        return source;
    }

    private static string ValidBundle(string commit, string extraPlaybook = "") => $$"""
        { "formatVersion": 1, "client": "acme", "tenantId": "{{Kit.TenantId}}", "commit": "{{commit}}", "playbooks": [
          { "mode": "DryRun", "definition": { "id": "one-one", "name": "N", "description": "D", "owner": "O", "trigger": { "everyIncident": true }, "steps": [ { "do": "revoke-sessions" } ] } }{{extraPlaybook}}
        ] }
        """;

    [Fact]
    public async Task Handles_utf8_bom_oversized_content_length_and_rejected_playbooks()
    {
        var stub = new StubHandler();
        var bomBytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(
            ValidBundle("c1", """, { "mode": "DryRun", "definition": { "id": "bad id!", "name": "Bad", "description": "D", "owner": "O", "trigger": { "everyIncident": true }, "steps": [] } }"""))).ToArray();
        stub.Respond(HttpStatusCode.OK, "", r =>
        {
            r.Content = new ByteArrayContent(bomBytes);
            r.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
        });

        var source = Create(stub);
        var set = await source.GetAsync(default);
        Assert.Equal("c1", set.Commit);
        Assert.Single(set.Playbooks);
        Assert.NotEmpty(set.Rejected);

        // Oversized Content-Length header hits the fast-path rejection and keeps c1.
        _time.Advance(TimeSpan.FromMinutes(2));
        stub.Respond(HttpStatusCode.OK, "", r => r.Content = new ByteArrayContent(new byte[PlaybookBundle.MaxBytes + 1]));
        Assert.Equal("c1", (await source.GetAsync(default)).Commit);

        // Cold start with network exception attaches inner exception; HTTP status failure does not.
        var coldStub = new StubHandler();
        var coldSource = Create(coldStub);
        var netEx = await Assert.ThrowsAsync<PlaybooksUnavailableException>(() => coldSource.GetAsync(default));
        Assert.NotNull(netEx.InnerException);

        coldStub.Respond(HttpStatusCode.InternalServerError);
        var httpEx = await Assert.ThrowsAsync<PlaybooksUnavailableException>(() => coldSource.GetAsync(default));
        Assert.Null(httpEx.InnerException);
    }

    [Fact]
    public async Task Concurrent_cold_start_waits_for_single_fetch_and_warm_refresh_returns_stale_immediately()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;

        var handler = new GateHandler(async ct =>
        {
            var n = Interlocked.Increment(ref calls);
            if (n == 1)
            {
                firstEntered.SetResult();
                await releaseFirst.Task.WaitAsync(ct);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(ValidBundle("c1"), Encoding.UTF8, "application/json") };
            }

            secondEntered.SetResult();
            await releaseSecond.Task.WaitAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(ValidBundle("c2"), Encoding.UTF8, "application/json") };
        });

        var source = Create(handler);

        // Cold start: two callers coalesce onto one storage fetch.
        var t1 = source.GetAsync(default);
        await firstEntered.Task;
        var t2 = source.GetAsync(default);
        releaseFirst.SetResult();
        var results = await Task.WhenAll(t1, t2);
        Assert.Equal(["c1", "c1"], results.Select(r => r.Commit));
        Assert.Equal(1, calls);

        // Warm refresh: second caller gets stale c1 immediately without waiting for storage.
        _time.Advance(TimeSpan.FromMinutes(2));
        var refreshTask = source.GetAsync(default);
        await secondEntered.Task;
        Assert.Equal("c1", (await source.GetAsync(default)).Commit);
        releaseSecond.SetResult();
        Assert.Equal("c2", (await refreshTask).Commit);
    }

    private sealed class GateHandler(Func<CancellationToken, Task<HttpResponseMessage>> handle) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handle(cancellationToken);
    }

    public void Dispose()
    {
        foreach (var s in _sources)
        {
            s.Dispose();
        }
    }
}

public class AzureAdaptersAndWiringCoverageTests
{
    private const string Key = "ab12cd34ef56ab12cd34ef56ab12cd34";
    private static readonly DateTimeOffset Now = new(2026, 11, 17, 1, 30, 0, TimeSpan.Zero);

    [Fact]
    public async Task LogsIngestionAuditSink_uploads_single_record_and_rejects_null()
    {
        var ingestion = Substitute.For<LogsIngestionClient>();
        IEnumerable<AuditRecord>? uploaded = null;
        ingestion.UploadAsync("dcr-1", "Custom-SoarAudit_CL", Arg.Do<IEnumerable<AuditRecord>>(r => uploaded = r), Arg.Any<LogsUploadOptions?>(), Arg.Any<CancellationToken>())
            .Returns(Substitute.For<Response>());

        var sink = new LogsIngestionAuditSink(ingestion, "dcr-1", "Custom-SoarAudit_CL");
        await Assert.ThrowsAsync<ArgumentNullException>(() => sink.WriteAsync(null!, default));

        var record = new AuditRecord(Now, Kit.IncidentArmId, "phish", "disable-user", "u1", "DryRun", "Auto", null, "Succeeded", null, "corr-1", Key, 42, "abc123");
        await sink.WriteAsync(record, default);

        Assert.Equal(record, Assert.Single(uploaded!));
    }

    [Fact]
    public async Task TableIdempotencyStore_covers_remove_claim_release_and_key_guards()
    {
        var table = Substitute.For<TableClient>();
        var store = new TableIdempotencyStore(table);

        await Assert.ThrowsAsync<ArgumentException>(() => store.GetAsync("a", default));
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryClaimAsync(" ", "o1", Now, Now.AddMinutes(5), default));

        table.DeleteEntityAsync("ab", Key, ETag.All, Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        await store.RemoveAsync(Key, default);
        await table.Received(1).DeleteEntityAsync("ab", Key, ETag.All, Arg.Any<CancellationToken>());

        // First claim inserts cleanly -> true.
        table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        Assert.True(await store.TryClaimAsync(Key, "owner-1", Now, Now.AddMinutes(5), default));

        // Release when owner matches deletes with ETag.
        var held = new TableEntity("doing-ab", Key) { ["Owner"] = "owner-1", ["Until"] = Now.AddMinutes(5), ETag = new ETag("e1") };
        table.GetEntityIfExistsAsync<TableEntity>("doing-ab", Key, cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(held));
        table.DeleteEntityAsync("doing-ab", Key, new ETag("e1"), Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        await store.ReleaseAsync(Key, "owner-1", default);
        await table.Received(1).DeleteEntityAsync("doing-ab", Key, new ETag("e1"), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task TableLeases_covers_vanished_row_retry_exhaustion_and_all_release_paths()
    {
        var table = Substitute.For<TableClient>();

        // 409 then row vanishes -> loops and succeeds on second AddEntityAsync.
        var addCalls = 0;
        table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns(_ =>
            ++addCalls == 1 ? Task.FromException<Response>(new RequestFailedException(409, "exists")) : Task.FromResult(Substitute.For<Response>()));
        table.GetEntityIfExistsAsync<TableEntity>("p", "k", cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(null));
        Assert.Null(await TableLeases.TryTakeAsync(table, "p", "k", new Lease("o1", Now.AddMinutes(5)), Now, default));
        Assert.Equal(2, addCalls);

        // Exhausting all 5 attempts throws InvalidOperationException.
        var busyTable = Substitute.For<TableClient>();
        busyTable.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns(_ => Task.FromException<Response>(new RequestFailedException(409, "exists")));
        busyTable.GetEntityIfExistsAsync<TableEntity>("p", "k", cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(null));
        await Assert.ThrowsAsync<InvalidOperationException>(() => TableLeases.TryTakeAsync(busyTable, "p", "k", new Lease("o1", Now.AddMinutes(5)), Now, default));

        // ReleaseAsync: missing row, wrong owner, missing Until column, 404 on delete, 412 on delete.
        var releaseTable = Substitute.For<TableClient>();
        releaseTable.GetEntityIfExistsAsync<TableEntity>("p", "missing", cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(null));
        await TableLeases.ReleaseAsync(releaseTable, "p", "missing", "o1", default);

        releaseTable.GetEntityIfExistsAsync<TableEntity>("p", "other", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new MaybeEntity(new TableEntity("p", "other") { ["Owner"] = "o2", ["Until"] = Now.AddMinutes(5), ETag = new ETag("e1") }));
        await TableLeases.ReleaseAsync(releaseTable, "p", "other", "o1", default);

        releaseTable.GetEntityIfExistsAsync<TableEntity>("p", "no-until", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new MaybeEntity(new TableEntity("p", "no-until") { ["Owner"] = "o1", ETag = new ETag("e2") }));
        await TableLeases.ReleaseAsync(releaseTable, "p", "no-until", "o1", default);
        await releaseTable.DidNotReceive().DeleteEntityAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<ETag>(), Arg.Any<CancellationToken>());

        releaseTable.GetEntityIfExistsAsync<TableEntity>("p", "gone", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new MaybeEntity(new TableEntity("p", "gone") { ["Owner"] = "o1", ["Until"] = Now.AddMinutes(5), ETag = new ETag("e3") }));
        releaseTable.DeleteEntityAsync("p", "gone", new ETag("e3"), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromException<Response>(new RequestFailedException(404, "not found")));
        await TableLeases.ReleaseAsync(releaseTable, "p", "gone", "o1", default);

        releaseTable.GetEntityIfExistsAsync<TableEntity>("p", "raced", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new MaybeEntity(new TableEntity("p", "raced") { ["Owner"] = "o1", ["Until"] = Now.AddMinutes(5), ETag = new ETag("e4") }));
        releaseTable.DeleteEntityAsync("p", "raced", new ETag("e4"), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromException<Response>(new RequestFailedException(412, "changed")));
        await TableLeases.ReleaseAsync(releaseTable, "p", "raced", "o1", default);
    }

    [Fact]
    public async Task TableAlertLedger_and_TableActionHistory_cover_clear_asked_first_count_and_guards()
    {
        var table = Substitute.For<TableClient>();
        var ledger = new TableAlertLedger(table);
        await Assert.ThrowsAsync<ArgumentException>(() => ledger.ClearAskedAsync("a", "o1", default));

        table.GetEntityIfExistsAsync<TableEntity>("asked-ab", "abcdef", cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(null));
        await ledger.ClearAskedAsync("abcdef", "o1", default);

        var history = new TableActionHistory(table);
        await Assert.ThrowsAsync<ArgumentException>(() => history.ListAsync(" ", default));

        table.GetEntityIfExistsAsync<TableEntity>("runs", "travel_2026111701", cancellationToken: Arg.Any<CancellationToken>()).Returns(new MaybeEntity(null));
        table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        Assert.Equal(1, await history.CountAsync("travel", Now, default));
    }

    [Fact]
    public async Task ServiceCollectionExtensions_wires_configured_endpoints_and_normalizes_trailing_slashes()
    {
        Assert.Equal(new Uri("https://api-au.security.microsoft.com/api/"),
            ServiceCollectionExtensions.EnsureTrailingSlash(new Uri("https://api-au.security.microsoft.com/api")));
        Assert.Equal(new Uri("https://graph.microsoft.com/v1.0/"),
            ServiceCollectionExtensions.EnsureTrailingSlash(new Uri("https://graph.microsoft.com/v1.0/")));

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Soar:TenantId"] = Kit.TenantId,
            ["Soar:Clients:GraphBaseUrl"] = "https://graph.microsoft.com/v1.0",
            ["Soar:Clients:DefenderBaseUrl"] = "https://api-au.security.microsoft.com/api",
            ["Soar:Clients:ArmBaseUrl"] = "https://management.azure.com",
            ["Soar:Clients:SentinelWorkspaceId"] = "99999999-8888-7777-6666-555555555555",
            ["Soar:Clients:AuditEndpoint"] = "https://dce.example.ingest.monitor.azure.com",
            ["Soar:Clients:AuditRuleId"] = "dcr-1234",
            ["Soar:Clients:PlaybookBundleUrl"] = "https://st.blob.core.windows.net/soar-content/playbooks.json",
            ["Soar:Clients:ApprovalWorkflowUrl"] = "https://la.example/approval?sig=x",
            ["Soar:Clients:PostCardWorkflowUrl"] = "https://la.example/notify?sig=x",
        }).Build();

        var services = new ServiceCollection()
            .AddLogging()
            .Configure<SoarOptions>(config.GetSection(SoarOptions.SectionName))
            .AddSoarCore()
            .AddSoarClients(config);

        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        Assert.IsType<LogsIngestionAuditSink>(provider.GetRequiredService<IAuditSink>());
        Assert.IsType<BlobPlaybookSource>(provider.GetRequiredService<IPlaybookSource>());
        Assert.IsType<ApprovalWorkflowClient>(provider.GetRequiredService<IApprovalRequester>());
        Assert.IsType<NotificationWorkflowClient>(provider.GetRequiredService<INotificationClient>());

        var factory = provider.GetRequiredService<IHttpClientFactory>();
        using var blobClient = factory.CreateClient(nameof(BlobPlaybookSource));
        Assert.NotNull(blobClient);
        using var armClient = factory.CreateClient(nameof(SentinelIncidentWriter));
        Assert.Equal(new Uri("https://management.azure.com/"), armClient.BaseAddress);

        // Exercise the BlobPlaybookSource HTTP factory lambda without hitting the network.
        var stubFactory = Substitute.For<IHttpClientFactory>();
        var stub = new StubHandler().Respond(HttpStatusCode.NotFound);
        stubFactory.CreateClient(nameof(BlobPlaybookSource)).Returns(_ => new HttpClient(stub, disposeHandler: false));
        services.AddSingleton(stubFactory);
        using var stubbedProvider = services.BuildServiceProvider();
        var blobSource = Assert.IsType<BlobPlaybookSource>(stubbedProvider.GetRequiredService<IPlaybookSource>());
        Assert.Empty((await blobSource.GetAsync(default)).Playbooks);
    }

    private sealed class MaybeEntity(TableEntity? value) : NullableResponse<TableEntity>
    {
        public override bool HasValue => value is not null;
        public override TableEntity? Value => value;
        public override Response GetRawResponse() => Substitute.For<Response>();
    }
}
