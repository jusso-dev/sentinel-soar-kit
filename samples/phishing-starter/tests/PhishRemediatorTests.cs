using System.Net;
using System.Text.Json;
using Azure.Core;
using Microsoft.Extensions.Logging.Abstractions;

namespace PhishStarter.Tests;

public class PhishRemediatorTests
{
    private const string MessageId = "73ca4154-58d8-43d0-a890-08dc18c52e6d";

    private static SoftDeleteRequest Request(params PhishMessage[] messages) =>
        new("/subscriptions/x/providers/Microsoft.SecurityInsights/Incidents/inc-1", "approver@contoso.com", messages);

    [Fact]
    public void Validate_accepts_a_good_request() =>
        Assert.Null(PhishRemediator.Validate(Request(new PhishMessage(MessageId, "hannah.jarvis@contoso.com"))));

    [Theory]
    [InlineData("not-a-guid", "hannah.jarvis@contoso.com")]
    [InlineData("{73ca4154-58d8-43d0-a890-08dc18c52e6d}", "hannah.jarvis@contoso.com")]
    [InlineData("73ca415458d843d0a89008dc18c52e6d", "hannah.jarvis@contoso.com")]
    [InlineData(MessageId, "x")]
    [InlineData(MessageId, "user@localhost")]
    [InlineData(MessageId, "Hannah <hannah.jarvis@contoso.com>")]
    [InlineData(null, "hannah.jarvis@contoso.com")]
    public void Validate_rejects_bad_messages(string? id, string recipient) =>
        Assert.NotNull(PhishRemediator.Validate(Request(new PhishMessage(id, recipient))));

    [Fact]
    public void Validate_rejects_null_message_entries() =>
        Assert.NotNull(PhishRemediator.Validate(new SoftDeleteRequest("inc-1", "a@contoso.com", [null!])));

    [Fact]
    public void Validate_rejects_no_messages_and_bad_incident_ids()
    {
        Assert.NotNull(PhishRemediator.Validate(null));
        Assert.NotNull(PhishRemediator.Validate(Request()));
        Assert.NotNull(PhishRemediator.Validate(new SoftDeleteRequest(" ", null, [new(MessageId, "a@contoso.com")])));
        Assert.NotNull(PhishRemediator.Validate(new SoftDeleteRequest("inc-1\nforged", null, [new(MessageId, "a@contoso.com")])));
        Assert.NotNull(PhishRemediator.Validate(new SoftDeleteRequest(new string('a', 501), null, [new(MessageId, "a@contoso.com")])));
    }

    [Fact]
    public void Validate_caps_the_batch()
    {
        var many = Enumerable.Range(0, PhishRemediator.MaxMessages + 1).Select(i => new PhishMessage(MessageId, $"u{i}@contoso.com")).ToArray();
        Assert.NotNull(PhishRemediator.Validate(Request(many)));
    }

    [Fact]
    public async Task DryRun_never_calls_Graph()
    {
        var handler = new StubHandler(HttpStatusCode.Accepted);
        var result = await Remediator(handler, dryRun: true).SoftDeleteAsync(Request(new PhishMessage(MessageId, "hannah.jarvis@contoso.com")), TestContext.Current.CancellationToken);

        Assert.Equal("dryRun", result.Status);
        Assert.Empty(handler.Bodies);
    }

    [Fact]
    public async Task Sends_one_remediation_for_unique_recipients()
    {
        var handler = new StubHandler(HttpStatusCode.Accepted, new Uri("https://security.microsoft.com/action-center/history"));
        var result = await Remediator(handler, dryRun: false).SoftDeleteAsync(
            Request(new PhishMessage(MessageId, "hannah.jarvis@contoso.com"), new PhishMessage(MessageId, "HANNAH.JARVIS@contoso.com"), new PhishMessage(MessageId, "preston.morales@contoso.com")),
            TestContext.Current.CancellationToken);

        Assert.Equal("submitted", result.Status);
        Assert.Equal(2, result.Count);
        Assert.Equal("https://security.microsoft.com/action-center/history", result.TrackingUrl);

        var sent = Assert.Single(handler.Bodies);
        Assert.Equal("https://graph.microsoft.com/v1.0/security/collaboration/analyzedEmails/remediate", handler.Uris.Single().ToString());
        Assert.Equal("Bearer", handler.Schemes.Single());
        using var json = JsonDocument.Parse(sent);
        Assert.Equal("softDelete", json.RootElement.GetProperty("action").GetString());
        Assert.False(json.RootElement.GetProperty("remediateSendersCopy").GetBoolean());
        Assert.Equal(2, json.RootElement.GetProperty("analyzedEmails").GetArrayLength());
    }

    [Fact]
    public async Task Empty_approver_and_missing_location_header_produce_clean_output()
    {
        var handler = new StubHandler(HttpStatusCode.Accepted, location: null);
        var result = await Remediator(handler, dryRun: false).SoftDeleteAsync(
            new SoftDeleteRequest("/subscriptions/x/Incidents/inc-2/", "   ", [new PhishMessage(MessageId, "hannah.jarvis@contoso.com")]),
            TestContext.Current.CancellationToken);

        Assert.Equal("submitted", result.Status);
        Assert.Null(result.TrackingUrl);
        Assert.DoesNotContain(": ", result.Summary, StringComparison.Ordinal);

        using var json = JsonDocument.Parse(Assert.Single(handler.Bodies));
        Assert.Equal("Phishing starter: incident inc-2", json.RootElement.GetProperty("displayName").GetString());
        Assert.Contains("Approved by an approver", json.RootElement.GetProperty("description").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reports_a_Graph_failure()
    {
        var handler = new StubHandler(HttpStatusCode.Forbidden);
        var result = await Remediator(handler, dryRun: false).SoftDeleteAsync(Request(new PhishMessage(MessageId, "hannah.jarvis@contoso.com")), TestContext.Current.CancellationToken);

        Assert.Equal("failed", result.Status);
        Assert.Contains("403", result.Summary, StringComparison.Ordinal);
    }

    private static PhishRemediator Remediator(StubHandler handler, bool dryRun) =>
        new(new HttpClient(handler) { BaseAddress = PhishRemediator.GraphBaseUrl }, new FakeCredential(), new PhishSettings(dryRun),
            NullLogger<PhishRemediator>.Instance);

    private sealed class FakeCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("test-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class StubHandler(HttpStatusCode status, Uri? location = null) : HttpMessageHandler
    {
        public List<string> Bodies { get; } = [];
        public List<Uri> Uris { get; } = [];
        public List<string> Schemes { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Uris.Add(request.RequestUri!);
            Schemes.Add(request.Headers.Authorization?.Scheme ?? "");
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            var response = new HttpResponseMessage(status) { Content = new StringContent("{\"error\":\"stub\"}") };
            response.Headers.Location = location;
            return response;
        }
    }
}
