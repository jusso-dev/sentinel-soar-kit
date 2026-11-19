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
