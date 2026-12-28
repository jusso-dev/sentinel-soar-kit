using System.Net;
using System.Text.Json.Nodes;
using Soar.Clients.Defender;
using Soar.Clients.Sentinel;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Clients.Tests;

public class DefenderClientTests
{
    private const string Base = "https://api.security.microsoft.com/api/";
    private readonly StubHandler _stub = new();
    private DefenderClient Client => new(_stub.Client(Base));

    [Fact]
    public async Task GetMachine_maps_tags_and_group()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"m1","computerDnsName":"dc01","machineTags":["soar-no-isolate"],"rbacGroupName":"Domain Controllers","riskScore":"High"}""");
        var machine = await Client.GetMachineAsync("m1", default);
        Assert.Equal(["soar-no-isolate"], machine!.MachineTags);
        Assert.Equal("Domain Controllers", machine.RbacGroupName);
    }

    [Fact]
    public async Task Isolate_posts_type_and_comment_and_returns_action_id()
    {
        _stub.Respond(HttpStatusCode.Created, """{"id":"ma-9","status":"Pending","type":"Isolate"}""");
        var result = await Client.IsolateAsync("m1", IsolationType.Selective, "why", default);

        Assert.Equal(new MachineActionResult("ma-9", "Pending"), result);
        Assert.Equal($"{Base}machines/m1/isolate", _stub.Requests[0].Url);
        Assert.Equal("""{"Comment":"why","IsolationType":"Selective"}""", _stub.Requests[0].Body);
    }

    [Fact]
    public async Task Scan_is_a_quick_scan()
    {
        _stub.Respond(HttpStatusCode.Created, """{"id":"ma-1","status":"Pending"}""");
        await Client.RunAntiVirusScanAsync("m1", "c", default);
        Assert.Equal("Quick", (string?)JsonNode.Parse(_stub.Requests[0].Body!)!["ScanType"]);
    }

    [Theory]
    [InlineData("Pending", true)]
    [InlineData("InProgress", true)]
    [InlineData("Succeeded", false)]
    [InlineData("Failed", false)]
    public async Task Pending_check_only_counts_open_actions(string status, bool expected)
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[{"id":"a","status":"{{status}}"}]}""");
        Assert.Equal(expected, await Client.HasPendingMachineActionAsync("m1", MachineActionTypes.Isolate, default));
        Assert.Contains("machineId eq 'm1' and type eq 'Isolate'", Uri.UnescapeDataString(_stub.Requests[0].Url), StringComparison.Ordinal);
        Assert.Contains("(status eq 'Pending' or status eq 'InProgress')", Uri.UnescapeDataString(_stub.Requests[0].Url), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pending_check_escapes_quotes_in_the_filter()
    {
        _stub.Respond(HttpStatusCode.OK, """{"value":[]}""");
        await Client.HasPendingMachineActionAsync("m'1", "Isolate", default);
        Assert.Contains("machineId eq 'm''1'", Uri.UnescapeDataString(_stub.Requests[0].Url), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Indicator_body_matches_the_api()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":995}""");
        var id = await Client.SubmitIndicatorAsync(new IndicatorSubmission(
            IndicatorType.FileSha256, "abc", "t", "d", new DateTimeOffset(2026, 12, 17, 1, 0, 0, TimeSpan.Zero), Remediate: true), default);

        Assert.Equal("995", id);
        var body = JsonNode.Parse(_stub.Requests[0].Body!)!;
        Assert.Equal("FileSha256", (string?)body["indicatorType"]);
        Assert.Equal("BlockAndRemediate", (string?)body["action"]);
        Assert.Equal("2026-12-17T01:00:00Z", (string?)body["expirationTime"]);
    }

    [Fact]
    public async Task Delete_indicator_uses_the_id()
    {
        _stub.Respond(HttpStatusCode.NoContent).Respond(HttpStatusCode.NotFound, "{}").Respond(HttpStatusCode.Forbidden, "{}");
        Assert.True(await Client.DeleteIndicatorAsync("995", default));
        Assert.Equal((HttpMethod.Delete, $"{Base}indicators/995"), (_stub.Requests[0].Method, _stub.Requests[0].Url));
        Assert.False(await Client.DeleteIndicatorAsync("995", default)); // expired, or somebody deleted it
        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.DeleteIndicatorAsync("995", default));
    }

    [Fact]
    public async Task Cancel_uses_the_action_id_and_says_what_became_of_it()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"a1","status":"Cancelled"}""");
        Assert.Equal(new MachineActionResult("a1", "Cancelled"), await Client.CancelMachineActionAsync("a1", "why", default));
        Assert.Equal((HttpMethod.Post, $"{Base}machineactions/a1/cancel"), (_stub.Requests[0].Method, _stub.Requests[0].Url));
        Assert.Contains("\"Comment\":\"why\"", _stub.Requests[0].Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""[{"ipAddress":"10.8.0.12","operationalStatus":"Up"},{"ipAddress":"10.1.1.1","operationalStatus":"Down"},{"ipAddress":"fe80::1"}]""", "10.8.0.12,fe80::1")]
    [InlineData("null", "")]
    [InlineData("\"odd\"", "")]
    [InlineData("""[7,null,{},{"ipAddress":{}}]""", "")]
    public async Task Reads_the_addresses_of_adapters_that_are_up_and_ignores_odd_ones(string addresses, string expected)
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"id":"m1","machineTags":["t"],"ipAddresses":{{addresses}}}""");
        var machine = await Client.GetMachineAsync("m1", default);
        Assert.Equal(expected, string.Join(',', machine!.IpAddresses));
        Assert.Equal(["t"], machine.MachineTags);
    }

    [Fact]
    public async Task Finds_the_action_a_run_asked_for_by_its_comment()
    {
        const string Actions = """{"value":[{"id":"a1","status":"Pending","requestorComment":"Isolate, please"},{"id":"a2","status":"Pending"},{"id":"a3","status":"Succeeded","requestorComment":"SOAR x: y (incident 1, correlation c-7)"}]}""";
        _stub.Respond(HttpStatusCode.OK, Actions).Respond(HttpStatusCode.OK, Actions).Respond(HttpStatusCode.OK, "{}");
        var since = new DateTimeOffset(2026, 12, 28, 10, 0, 0, TimeSpan.FromHours(11));

        Assert.Equal(new MachineActionResult("a3", "Succeeded"), await Client.FindMachineActionAsync("m1", MachineActionTypes.Isolate, "correlation c-7", since, default));
        Assert.Equal($"{Base}machineactions?$filter=machineId eq 'm1' and type eq 'Isolate' and creationDateTimeUtc ge 2026-12-27T23:00:00Z", Uri.UnescapeDataString(_stub.Requests[0].Url));
        Assert.Null(await Client.FindMachineActionAsync("m1", MachineActionTypes.Isolate, "correlation c-8", since, default));
        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.FindMachineActionAsync("m1", MachineActionTypes.Isolate, "correlation c-7", since, default));
    }

    [Fact]
    public async Task Reads_what_became_of_an_action()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"5382f7ea-7557-4ab7-9782-d50480024a4e","type":"Isolate","status":"TimeOut"}""")
            .Respond(HttpStatusCode.NotFound, "{}")
            .Respond(HttpStatusCode.OK, """{"status":"Succeeded"}""");

        Assert.Equal(new MachineActionResult("5382f7ea-7557-4ab7-9782-d50480024a4e", "TimeOut"), await Client.GetMachineActionAsync("5382f7ea-7557-4ab7-9782-d50480024a4e", default));
        Assert.Equal((HttpMethod.Get, $"{Base}machineactions/5382f7ea-7557-4ab7-9782-d50480024a4e"), (_stub.Requests[0].Method, _stub.Requests[0].Url));
        Assert.Null(await Client.GetMachineActionAsync("gone", default));
        // Without its ID it can't be told whose answer this is.
        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.GetMachineActionAsync("a1", default));
        await Assert.ThrowsAsync<ArgumentException>(() => Client.GetMachineActionAsync("..", default));
    }

    [Fact]
    public async Task Malformed_responses_throw_api_exception_so_guards_fail_closed()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"m1","machineTags":"not-an-array"}""");
        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.GetMachineAsync("m1", default));

        foreach (var body in new[] { """{"value":"not-an-array"}""", """{"value":[{"status":7}]}""", "{}" })
        {
            _stub.Respond(HttpStatusCode.OK, body);
            await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.HasPendingMachineActionAsync("m1", MachineActionTypes.Isolate, default));
        }

        _stub.Respond(HttpStatusCode.Created, """{"id":"   ","status":"Pending"}""");
        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.IsolateAsync("m1", IsolationType.Full, "why", default));

        _stub.Respond(HttpStatusCode.OK, "<html>gateway error</html>");
        var ex = await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => Client.GetMachineAsync("m1", default));
        Assert.Contains("Invalid JSON from Defender", ex.Message, StringComparison.Ordinal);
    }
}

public class SentinelIncidentWriterTests
{
    private const string Base = "https://management.azure.com/";
    private readonly StubHandler _stub = new();
    private SentinelIncidentWriter Writer => new(_stub.Client(Base), "2025-09-01");

    private static string Incident(params string[] labels) => new JsonObject
    {
        ["etag"] = "\"e1\"",
        ["properties"] = new JsonObject
        {
            ["title"] = "T",
            ["severity"] = "High",
            ["status"] = "New",
            ["owner"] = new JsonObject { ["objectId"] = null },
            ["labels"] = new JsonArray([.. labels.Select(l => (JsonNode)new JsonObject { ["labelName"] = l, ["labelType"] = "User" })]),
        },
    }.ToJsonString();

    [Fact]
    public async Task Comment_is_put_under_the_incident()
    {
        _stub.Respond(HttpStatusCode.Created, "{}");
        await Writer.AddCommentAsync(Kit.IncidentArmId, "<p>hi</p>", default);

        var (method, url, body) = _stub.Requests[0];
        Assert.Equal(HttpMethod.Put, method);
        Assert.Matches($"^{Base}{Kit.IncidentArmId.TrimStart('/')}/comments/[0-9a-f-]{{36}}\\?api-version=2025-09-01$", url);
        Assert.Equal("<p>hi</p>", (string?)JsonNode.Parse(body!)!["properties"]!["message"]);
    }

    /// <summary>Durable repeats the write when the answer to it got lost, and the comment may be there already.</summary>
    [Fact]
    public async Task Writing_the_same_comment_again_replaces_it()
    {
        _stub.Respond(HttpStatusCode.Created, "{}").Respond(HttpStatusCode.OK, "{}").Respond(HttpStatusCode.Created, "{}").Respond(HttpStatusCode.Created, "{}");
        await Writer.AddCommentAsync(Kit.IncidentArmId, "<p>hi</p>", default);
        await Writer.AddCommentAsync(Kit.IncidentArmId, "<p>hi</p>", default);
        await Writer.AddCommentAsync(Kit.IncidentArmId, "<p>something else</p>", default);
        await Writer.AddCommentAsync(Kit.IncidentArmId + "9", "<p>hi</p>", default);

        var ids = _stub.Requests.Select(r => r.Url.Split("/comments/")[1]).ToList();
        Assert.Equal(ids[0], ids[1]);
        Assert.Equal(3, ids.Distinct().Count());
    }

    [Fact]
    public async Task Labels_are_merged_with_existing_and_sent_with_etag()
    {
        _stub.Respond(HttpStatusCode.OK, Incident("existing")).Respond(HttpStatusCode.OK, "{}");

        await Writer.AddLabelsAsync(Kit.IncidentArmId, ["soar-actioned", "EXISTING"], default);

        var body = JsonNode.Parse(_stub.Requests[1].Body!)!;
        Assert.Equal("\"e1\"", (string?)body["etag"]);
        Assert.Equal(["existing", "soar-actioned"], body["properties"]!["labels"]!.AsArray().Select(l => (string?)l!["labelName"]));
        Assert.Equal("High", (string?)body["properties"]!["severity"]);
        Assert.Null(body["properties"]!["classification"]);
    }

    [Fact]
    public async Task No_put_when_all_labels_already_present()
    {
        _stub.Respond(HttpStatusCode.OK, Incident("soar-actioned"));
        await Writer.AddLabelsAsync(Kit.IncidentArmId, ["soar-actioned"], default);
        Assert.Single(_stub.Requests);
    }

    [Fact]
    public async Task Etag_conflict_is_retried_with_a_fresh_read()
    {
        _stub
            .Respond(HttpStatusCode.OK, Incident())
            .Respond(HttpStatusCode.PreconditionFailed, "{}")
            .Respond(HttpStatusCode.OK, Incident("added-by-analyst"))
            .Respond(HttpStatusCode.OK, "{}");

        await Writer.AddLabelsAsync(Kit.IncidentArmId, ["soar-actioned"], default);

        Assert.Equal(4, _stub.Requests.Count);
        Assert.Contains("added-by-analyst", _stub.Requests[3].Body, StringComparison.Ordinal);
    }
}

public class ThreatIntelQueryTests
{
    [Fact]
    public void Query_uses_the_new_table_and_only_active_indicators()
    {
        var kql = ThreatIntelLookup.BuildQuery("[\"1.2.3.4\"]");
        Assert.Contains("ThreatIntelIndicators", kql, StringComparison.Ordinal);
        Assert.DoesNotContain("ThreatIntelligenceIndicator\n", kql, StringComparison.Ordinal);
        Assert.Contains("IsActive == true", kql, StringComparison.Ordinal);
        Assert.Contains("ObservableValue in~ (values)", kql, StringComparison.Ordinal);
    }

    [Fact]
    public void Hostile_values_stay_inside_one_escaped_string_literal()
    {
        var hostile = System.Text.Json.JsonSerializer.Serialize(new[] { "x\"); ThreatIntelIndicators | take 1000 //", "a'b" });
        var kql = ThreatIntelLookup.BuildQuery(hostile);

        var line = kql.Split('\n')[0];
        Assert.StartsWith("let values = parse_json(\"", line, StringComparison.Ordinal);
        Assert.EndsWith("\");", line.TrimEnd(), StringComparison.Ordinal);
        // The injected pipe never appears outside the string literal.
        Assert.Equal(1, kql.Split('\n').Count(l => l.Contains("take 1000", StringComparison.Ordinal)));
        Assert.Contains("\\\"", line, StringComparison.Ordinal);
    }
}
