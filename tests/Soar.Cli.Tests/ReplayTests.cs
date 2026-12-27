using System.Net;
using System.Net.Sockets;
using System.Text;
using Soar.Replay;

namespace Soar.Cli.Tests;

public sealed class ReplayTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("soar-replay-").FullName;

    private string WriteFixture(string name, string content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, content, Encoding.UTF8);
        return path;
    }

    private static async Task<(int Code, string Out, string Err)> RunAsync(
        string[] args,
        Func<string, string?>? getEnv = null,
        Func<HttpMessageHandler>? createHandler = null,
        TimeSpan? timeout = null)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = await ReplayApp.RunAsync(args, stdout, stderr, getEnv ?? (_ => null), createHandler, timeout);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("help")]
    public async Task Help_prints_usage_and_exits_zero(string arg)
    {
        var (code, stdout, stderr) = await RunAsync([arg]);
        Assert.Equal(0, code);
        Assert.Contains("usage: soar-replay", stdout, StringComparison.Ordinal);
        Assert.Empty(stderr);
    }

    [Fact]
    public async Task Invalid_argument_counts_return_exit_code_2()
    {
        Assert.Equal(2, (await RunAsync([])).Code);
        Assert.Equal(2, (await RunAsync(["fixture.json"])).Code);
        Assert.Equal(2, (await RunAsync(["a.json", "respond-user", "http://localhost:7071", "extra"])).Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("../escape")]
    [InlineData("respond/user")]
    [InlineData("Respond-User")]
    [InlineData("-respond-user")]
    [InlineData("1respond")]
    [InlineData("respond_user")]
    [InlineData("respond-user?x=1")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task Invalid_playbook_segments_are_rejected(string playbook)
    {
        var fixture = WriteFixture("valid.json", """{"ok":true}""");
        var res = await RunAsync([fixture, playbook, "http://127.0.0.1:7071"]);
        Assert.Equal(2, res.Code);
        Assert.Contains("Invalid playbook type", res.Err, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://example.com")]
    [InlineData("http://10.0.0.1:7071")]
    [InlineData("ftp://localhost:7071")]
    [InlineData("not-a-url")]
    [InlineData("http://user:pass@localhost:7071")]
    [InlineData("http://localhost:7071/?a=1")]
    [InlineData("http://localhost:7071/#frag")]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Invalid_or_non_loopback_urls_are_refused(string url)
    {
        var fixture = WriteFixture("valid.json", """{"ok":true}""");
        var res = await RunAsync([fixture, "respond-user", url]);
        Assert.Equal(2, res.Code);
        Assert.Contains("Refusing to post", res.Err, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://localhost:7071", "http://localhost:7071/")]
    [InlineData("http://127.0.0.1:7071/", "http://127.0.0.1:7071/")]
    [InlineData("http://[::1]:7071", "http://[::1]:7071/")]
    [InlineData("https://localhost:7071/prefix", "https://localhost:7071/prefix/")]
    public void TryParseLoopbackBaseUrl_accepts_loopback_and_normalizes_trailing_slash(string raw, string expected)
    {
        Assert.True(ReplayApp.TryParseLoopbackBaseUrl(raw, out var uri));
        Assert.Equal(expected, uri!.AbsoluteUri);
    }

    [Fact]
    public async Task Missing_invalid_oversized_and_malformed_json_fixtures_return_exit_code_2()
    {
        Assert.Equal(2, (await RunAsync(["", "respond-user", "http://127.0.0.1:7071"])).Code);
        Assert.Equal(2, (await RunAsync(["bad\0path.json", "respond-user", "http://127.0.0.1:7071"])).Code);

        var missing = await RunAsync([Path.Combine(_dir, "missing.json"), "respond-user", "http://127.0.0.1:7071"]);
        Assert.Equal(2, missing.Code);
        Assert.Contains("Fixture file not found", missing.Err, StringComparison.Ordinal);

        var badJson = WriteFixture("bad.json", "{ not json");
        var malformed = await RunAsync([badJson, "respond-user", "http://127.0.0.1:7071"]);
        Assert.Equal(2, malformed.Code);
        Assert.Contains("isn't valid JSON", malformed.Err, StringComparison.Ordinal);

        var hugePath = Path.Combine(_dir, "huge.json");
        using (var fs = File.Create(hugePath))
        {
            fs.SetLength(ReplayApp.MaxFixtureBytes + 1);
        }

        var huge = await RunAsync([hugePath, "respond-user", "http://127.0.0.1:7071"]);
        Assert.Equal(2, huge.Code);
        Assert.Contains("exceeds the", huge.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Env_resolution_prefers_http_falls_back_to_https_then_default_and_preserves_prefix()
    {
        var fixture = WriteFixture("incident.json", """{"id":"1"}""");
        Uri? seen = null;
        string? seenBody = null;
        string? seenContentType = null;

        HttpMessageHandler MakeHandler(HttpStatusCode status, string responseBody) => new StubHandler(async req =>
        {
            seen = req.RequestUri;
            seenContentType = req.Content?.Headers.ContentType?.MediaType;
            seenBody = req.Content is null ? null : await req.Content.ReadAsStringAsync();
            return new HttpResponseMessage(status) { Content = new StringContent(responseBody, Encoding.UTF8, "application/json") };
        });

        var fromHttp = await RunAsync([fixture, "respond-user"],
            getEnv: k => k switch { "services__responder__http__0" => "http://127.0.0.1:17071", "services__responder__https__0" => "https://127.0.0.1:17443", _ => null },
            createHandler: () => MakeHandler(HttpStatusCode.Accepted, """{"status":"accepted"}"""));
        Assert.Equal(0, fromHttp.Code);
        Assert.Equal("http://127.0.0.1:17071/api/incidents/respond-user", seen?.AbsoluteUri);
        Assert.Equal("application/json", seenContentType);
        Assert.Equal("""{"id":"1"}""", seenBody);
        Assert.Contains("202 Accepted", fromHttp.Out, StringComparison.Ordinal);
        Assert.Contains("accepted", fromHttp.Out, StringComparison.Ordinal);

        var fromHttps = await RunAsync([fixture, "respond-playbooks"],
            getEnv: k => k switch { "services__responder__http__0" => "  ", "services__responder__https__0" => "https://localhost:17443/sub", _ => null },
            createHandler: () => MakeHandler(HttpStatusCode.Accepted, "ok"));
        Assert.Equal(0, fromHttps.Code);
        Assert.Equal("https://localhost:17443/sub/api/incidents/respond-playbooks", seen?.AbsoluteUri);

        var fromDefault = await RunAsync([fixture, "notify"],
            getEnv: _ => null,
            createHandler: () => MakeHandler(HttpStatusCode.BadRequest, "bad payload"));
        Assert.Equal(1, fromDefault.Code);
        Assert.Equal("http://localhost:7071/api/incidents/notify", seen?.AbsoluteUri);
        Assert.Contains("400 BadRequest", fromDefault.Out, StringComparison.Ordinal);
        Assert.Contains("bad payload", fromDefault.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Network_errors_and_timeouts_return_exit_code_1_with_clean_messages()
    {
        var fixture = WriteFixture("incident.json", """{"id":"1"}""");

        var network = await RunAsync([fixture, "respond-user", "http://127.0.0.1:7071"],
            createHandler: () => new StubHandler(_ => throw new HttpRequestException("connection refused")));
        Assert.Equal(1, network.Code);
        Assert.Contains("Couldn't reach http://127.0.0.1:7071/", network.Err, StringComparison.Ordinal);

        var timedOut = await RunAsync([fixture, "respond-user", "http://127.0.0.1:7071"],
            createHandler: () => new StubHandler(async (_, ct) => { await Task.Delay(TimeSpan.FromSeconds(5), ct); return new HttpResponseMessage(HttpStatusCode.OK); }),
            timeout: TimeSpan.FromMilliseconds(50));
        Assert.Equal(1, timedOut.Code);
        Assert.Contains("Timed out posting to http://127.0.0.1:7071/", timedOut.Err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Real_sockets_handler_succeeds_on_202_and_refuses_to_follow_302_redirects()
    {
        var fixture = WriteFixture("incident.json", """{"incident":1}""");

        // Local TCP loopback server verifies the real SocketsHttpHandler (AllowAutoRedirect = false).
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var baseUrl = $"http://127.0.0.1:{port}";

        async Task ServeOneAsync(string statusLine, string extraHeaders, string responseBody)
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var buf = new byte[4096];
            _ = await stream.ReadAsync(buf);
            var bodyBytes = Encoding.UTF8.GetBytes(responseBody);
            var raw = $"HTTP/1.1 {statusLine}\r\n{extraHeaders}Content-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n{responseBody}";
            await stream.WriteAsync(Encoding.UTF8.GetBytes(raw));
        }

        var okServer = ServeOneAsync("202 Accepted", "Content-Type: application/json\r\n", """{"accepted":true}""");
        var okRes = await RunAsync([fixture, "respond-user", baseUrl]);
        await okServer;
        Assert.Equal(0, okRes.Code);
        Assert.Contains("202 Accepted", okRes.Out, StringComparison.Ordinal);
        Assert.Contains("accepted", okRes.Out, StringComparison.Ordinal);

        var redirServer = ServeOneAsync("302 Found", "Location: https://example.com/\r\n", "");
        var redirRes = await RunAsync([fixture, "respond-user", baseUrl]);
        await redirServer;
        Assert.Equal(1, redirRes.Code);
        Assert.Contains("302 Found", redirRes.Out, StringComparison.Ordinal);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _send;

        public StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send)
            : this((req, _) => send(req))
        {
        }

        public StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) => _send = send;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _send(request, cancellationToken);
    }
}
