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
        TimeSpan? timeout = null,
        string? cwd = null,
        TimeSpan? pollInterval = null)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = await ReplayApp.RunAsync(args, stdout, stderr, getEnv ?? (_ => null), createHandler, timeout, cwd, pollInterval);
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

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }

    [Fact]
    public async Task List_and_inspect_discover_repository_fixtures_and_emit_json()
    {
        var root = RepoRoot();

        var listed = await RunAsync(["list"], cwd: root);
        Assert.Equal(0, listed.Code);
        Assert.Contains("identity-high", listed.Out, StringComparison.Ordinal);
        Assert.Contains("Impossible travel activity", listed.Out, StringComparison.Ordinal);
        Assert.Contains("phish-malicious", listed.Out, StringComparison.Ordinal);

        var listedJson = await RunAsync(["list", "--json"], cwd: root);
        Assert.Equal(0, listedJson.Code);
        using (var doc = System.Text.Json.JsonDocument.Parse(listedJson.Out))
        {
            var arr = doc.RootElement.GetProperty("fixtures");
            Assert.True(arr.GetArrayLength() >= 10);
        }

        var inspected = await RunAsync(["inspect", "phish-malicious"], cwd: root);
        Assert.Equal(0, inspected.Code);
        Assert.Contains("Email messages containing malicious URL removed after delivery", inspected.Out, StringComparison.Ordinal);
        Assert.Contains("[MailMessage]", inspected.Out, StringComparison.Ordinal);
        Assert.Contains("respond-email", inspected.Out, StringComparison.Ordinal);

        var inspectedJson = await RunAsync(["inspect", "identity-high", "--json"], cwd: root);
        Assert.Equal(0, inspectedJson.Code);
        using (var doc = System.Text.Json.JsonDocument.Parse(inspectedJson.Out))
        {
            Assert.Equal("identity-high", doc.RootElement.GetProperty("name").GetString());
            Assert.Equal("High", doc.RootElement.GetProperty("severity").GetString());
            Assert.Contains("respond-user", doc.RootElement.GetProperty("suggestedPlaybooks").EnumerateArray().Select(e => e.GetString()));
        }
    }

    [Fact]
    public async Task Short_sample_name_resolves_from_fixtures_folder_and_symlinks_are_rejected()
    {
        var sampleJson = """{"object":{"properties":{"title":"Sample alert","severity":"High"}}}""";
        var target = WriteFixture("custom-sample.json", sampleJson);
        var link = Path.Combine(_dir, "linked.json");
        File.CreateSymbolicLink(link, target);

        string? postedBody = null;
        var res = await RunAsync(["custom-sample", "respond-playbooks", "http://127.0.0.1:7071", "--fixtures", _dir],
            createHandler: () => new StubHandler(async req =>
            {
                postedBody = await req.Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("""{"id":"run-1"}""", Encoding.UTF8, "application/json") };
            }));
        Assert.Equal(0, res.Code);
        Assert.Equal(sampleJson, postedBody);

        var symlinkReplay = await RunAsync([link, "respond-user", "http://127.0.0.1:7071"]);
        Assert.Equal(2, symlinkReplay.Code);
        Assert.Contains("Symlinks aren't allowed", symlinkReplay.Err, StringComparison.Ordinal);

        var listed = await RunAsync(["list", "--fixtures", _dir]);
        Assert.Equal(0, listed.Code);
        Assert.Contains("custom-sample", listed.Out, StringComparison.Ordinal);
        Assert.DoesNotContain("linked", listed.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wait_polls_same_origin_status_until_completion_and_rejects_unsafe_status_urls()
    {
        var fixture = WriteFixture("incident.json", """{"id":"1"}""");

        var polls = 0;
        var completed = await RunAsync([fixture, "respond-playbooks", "http://127.0.0.1:7071", "--wait", "--timeout", "10"],
            createHandler: () => new StubHandler(req =>
            {
                if (req.Method == HttpMethod.Post)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted)
                    {
                        Content = new StringContent("""{"id":"i1","statusQueryGetUri":"http://127.0.0.1:7071/runtime/webhooks/durabletask/instances/i1"}""", Encoding.UTF8, "application/json"),
                    });
                }

                polls++;
                var body = polls == 1
                    ? """{"runtimeStatus":"Running"}"""
                    : """{"runtimeStatus":"Completed","output":{"actions":2}}""";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
            }),
            pollInterval: TimeSpan.FromMilliseconds(5));

        Assert.Equal(0, completed.Code);
        Assert.Equal(2, polls);
        Assert.Contains("Status: Running", completed.Out, StringComparison.Ordinal);
        Assert.Contains("Status: Completed", completed.Out, StringComparison.Ordinal);
        Assert.Contains("\"actions\": 2", completed.Out, StringComparison.Ordinal);

        var failed = await RunAsync([fixture, "respond-playbooks", "http://127.0.0.1:7071", "--wait"],
            createHandler: () => new StubHandler(req => Task.FromResult(req.Method == HttpMethod.Post
                ? new HttpResponseMessage(HttpStatusCode.Accepted)
                {
                    Content = new StringContent("""{"statusQueryGetUri":"http://127.0.0.1:7071/status/fail"}""", Encoding.UTF8, "application/json"),
                }
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"runtimeStatus":"Failed","output":"boom"}""", Encoding.UTF8, "application/json"),
                })),
            pollInterval: TimeSpan.FromMilliseconds(5));
        Assert.Equal(1, failed.Code);
        Assert.Contains("Status: Failed", failed.Out, StringComparison.Ordinal);

        // Cross-origin or different-port statusQueryGetUri must be refused without polling.
        var crossOriginPolled = false;
        var unsafeStatus = await RunAsync([fixture, "respond-playbooks", "http://127.0.0.1:7071", "--wait"],
            createHandler: () => new StubHandler(req =>
            {
                if (req.Method == HttpMethod.Get)
                {
                    crossOriginPolled = true;
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted)
                {
                    Content = new StringContent("""{"statusQueryGetUri":"http://127.0.0.1:9999/steal"}""", Encoding.UTF8, "application/json"),
                });
            }));
        Assert.Equal(1, unsafeStatus.Code);
        Assert.False(crossOriginPolled);
        Assert.Contains("Refusing to poll", unsafeStatus.Err, StringComparison.Ordinal);

        // Invalid --timeout values return exit code 2.
        var badTimeout = await RunAsync([fixture, "respond-playbooks", "--wait", "--timeout", "0"]);
        Assert.Equal(2, badTimeout.Code);
        Assert.Contains("--timeout must be", badTimeout.Err, StringComparison.Ordinal);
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
