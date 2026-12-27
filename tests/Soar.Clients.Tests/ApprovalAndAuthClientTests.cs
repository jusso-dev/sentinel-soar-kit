using System.Net;
using System.Text.Json.Nodes;
using Azure.Core;
using Soar.Clients.Http;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Clients.Tests;

public class ApprovalWorkflowClientTests
{
    private static readonly Uri Trigger = new("https://la-soar.example/workflows/approval/triggers/manual/invoke?sig=SECRET");

    private static ApprovalRequest Request() => new(
        "respond-user-abc", Kit.IncidentArmId, "Impossible travel", IncidentSeverity.High,
        [new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r")],
        ["note"], TimeSpan.FromMinutes(30), "c1");

    [Fact]
    public async Task Posts_card_content_and_no_callback_url()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        await new ApprovalWorkflowClient(new HttpClient(stub), Trigger).RequestAsync(Request() with { CardId = "2.1" }, new JsonObject { ["type"] = "AdaptiveCard" }, default);

        var (method, url, body) = Assert.Single(stub.Requests);
        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal(Trigger.ToString(), url);
        var json = JsonNode.Parse(body!)!;
        // The workflow builds the callback from its own settings; a URL in the body could redirect its token.
        Assert.Null(json["callbackUrl"]);
        Assert.Equal("respond-user-abc", (string?)json["instanceId"]);
        Assert.Equal(30, (int)json["timeoutMinutes"]!);
        Assert.Equal("High", (string?)json["severity"]);
        Assert.Equal("2.1", (string?)json["cardId"]);
        Assert.Equal("RequiresApproval", (string?)json["steps"]![0]!["mode"]);
        Assert.Equal("AdaptiveCard", (string?)json["card"]!["type"]);
    }

    /// <summary>A Logic App Request trigger records no body for a chunked request (found in the dev tenant).</summary>
    [Fact]
    public async Task Request_has_a_content_length_not_chunked_encoding()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        await new ApprovalWorkflowClient(new HttpClient(stub), Trigger).RequestAsync(Request(), new JsonObject { ["type"] = "AdaptiveCard" }, default);

        Assert.True(Assert.Single(stub.ContentLengths) > 0);
    }

    [Fact]
    public async Task Failure_never_leaks_the_sas_signature()
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Unauthorized, "{\"error\":\"bad sig\"}");
        var ex = await Assert.ThrowsAsync<ApiException>(() => new ApprovalWorkflowClient(new HttpClient(stub), Trigger).RequestAsync(Request(), new JsonObject(), default));
        Assert.DoesNotContain("SECRET", ex.Message, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, ex.StatusCode);
    }

    [Theory]
    [InlineData(20, 1)]
    [InlineData(61, 2)]
    [InlineData(0, 1)]
    public async Task Sub_minute_or_fractional_timeout_rounds_up_to_at_least_one_minute(int seconds, int expectedMinutes)
    {
        var stub = new StubHandler().Respond(HttpStatusCode.Accepted);
        var req = Request() with { Timeout = TimeSpan.FromSeconds(seconds) };
        await new ApprovalWorkflowClient(new HttpClient(stub), Trigger).RequestAsync(req, new JsonObject(), default);

        var json = JsonNode.Parse(Assert.Single(stub.Requests).Body!)!;
        Assert.Equal(expectedMinutes, (int)json["timeoutMinutes"]!);
    }
}

public class BearerTokenHandlerTests
{
    private sealed class FixedCredential : TokenCredential
    {
        public List<string> Scopes { get; } = [];

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Scopes.AddRange(requestContext.Scopes);
            return ValueTask.FromResult(new AccessToken("tok-123", DateTimeOffset.UtcNow.AddHours(1)));
        }
    }

    private sealed class CaptureHandler : HttpMessageHandler
    {
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    [Fact]
    public async Task Adds_a_bearer_token_for_the_configured_scope()
    {
        var credential = new FixedCredential();
        var capture = new CaptureHandler();
        using var client = new HttpClient(new BearerTokenHandler(credential, "https://graph.microsoft.com/.default") { InnerHandler = capture });

        await client.GetAsync(new Uri("https://graph.microsoft.com/v1.0/me"));

        Assert.Equal("Bearer tok-123", capture.Authorization);
        Assert.Equal(["https://graph.microsoft.com/.default"], credential.Scopes);
    }
}
