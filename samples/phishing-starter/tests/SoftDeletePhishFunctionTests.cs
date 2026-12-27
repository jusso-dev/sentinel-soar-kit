using System.Net;
using System.Text;
using Azure.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;

namespace PhishStarter.Tests;

public class SoftDeletePhishFunctionTests
{
    [Theory]
    [InlineData("not json")]
    [InlineData("{\"incidentId\":\"inc-1\",\"messages\":[]}")]
    [InlineData("{\"incidentId\":\"inc-1\",\"messages\":[null]}")]
    public async Task Bad_bodies_get_400(string body)
    {
        var result = await Function().Run(Request(body));
        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public async Task Sample_request_is_accepted_in_DryRun()
    {
        var body = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "sample-request.json"), TestContext.Current.CancellationToken);
        var result = Assert.IsType<OkObjectResult>(await Function().Run(Request(body)));
        Assert.Equal("dryRun", Assert.IsType<SoftDeleteResult>(result.Value).Status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Oversized_body_gets_413_with_or_without_content_length(bool includeContentLength)
    {
        var context = new DefaultHttpContext();
        var bytes = new byte[SoftDeletePhishFunction.MaxBodyBytes + 1];
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        if (includeContentLength)
        {
            context.Request.ContentLength = bytes.Length;
        }

        context.Request.Body = new MemoryStream(bytes);
        var result = Assert.IsType<StatusCodeResult>(await Function().Run(context.Request));
        Assert.Equal(StatusCodes.Status413PayloadTooLarge, result.StatusCode);
    }

    [Fact]
    public async Task Graph_failure_returns_502_and_accepted_returns_200()
    {
        var body = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "sample-request.json"), TestContext.Current.CancellationToken);

        var failFn = new SoftDeletePhishFunction(new PhishRemediator(
            new HttpClient(new StatusHandler(HttpStatusCode.Forbidden)) { BaseAddress = PhishRemediator.GraphBaseUrl },
            new StubCredential(), new PhishSettings(DryRun: false), NullLogger<PhishRemediator>.Instance));
        var failResult = Assert.IsType<ObjectResult>(await failFn.Run(Request(body)));
        Assert.Equal(StatusCodes.Status502BadGateway, failResult.StatusCode);
        Assert.Equal("failed", Assert.IsType<SoftDeleteResult>(failResult.Value).Status);

        var okFn = new SoftDeletePhishFunction(new PhishRemediator(
            new HttpClient(new StatusHandler(HttpStatusCode.Accepted)) { BaseAddress = PhishRemediator.GraphBaseUrl },
            new StubCredential(), new PhishSettings(DryRun: false), NullLogger<PhishRemediator>.Instance));
        var okResult = Assert.IsType<OkObjectResult>(await okFn.Run(Request(body)));
        Assert.Equal("submitted", Assert.IsType<SoftDeleteResult>(okResult.Value).Status);
    }

    private sealed class StubCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("token", DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent("{}") });
    }

    private static SoftDeletePhishFunction Function() =>
        new(new PhishRemediator(new HttpClient(new NeverHandler()), new NoCredential(), new PhishSettings(DryRun: true), NullLogger<PhishRemediator>.Instance));

    private static HttpRequest Request(string body)
    {
        var context = new DefaultHttpContext();
        var bytes = Encoding.UTF8.GetBytes(body);
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = bytes.Length;
        context.Request.Body = new MemoryStream(bytes);
        return context.Request;
    }

    private sealed class NeverHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("DryRun must not call Graph.");
    }

    private sealed class NoCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("DryRun must not get a token.");

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("DryRun must not get a token.");
    }
}
