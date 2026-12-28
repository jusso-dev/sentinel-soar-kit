using System.Text.RegularExpressions;
using Azure;
using Azure.Data.Tables;
using NSubstitute;
using Soar.Clients.Azure;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.State;

namespace Soar.Clients.Tests;

/// <summary>The Azure SDK adapters: the idempotency table and the audit table contract.</summary>
public partial class AzureAdapterTests
{
    private const string Key = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56abcd";

    [Fact]
    public async Task Idempotency_result_round_trips_through_table_storage()
    {
        TableEntity? stored = null;
        var table = Substitute.For<TableClient>();
        table.UpsertEntityAsync(Arg.Do<TableEntity>(e => stored = e), TableUpdateMode.Replace, Arg.Any<CancellationToken>())
            .Returns(Substitute.For<Response>());
        var store = new TableIdempotencyStore(table);

        var done = new DoneAction(new ActionResult(ActionStatus.Succeeded, "Account disabled.", "ext-1", null), new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero)) { By = "corr-1" };
        await store.SetAsync(Key, done, default);

        Assert.NotNull(stored);
        Assert.Equal(("ab", Key), (stored!.PartitionKey, stored.RowKey));
        table.GetEntityIfExistsAsync<TableEntity>("ab", Key, cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new Found(stored));

        var read = await store.GetAsync(Key, default);

        Assert.Equal(done, read);
    }

    [Fact]
    public async Task Missing_idempotency_record_is_null()
    {
        var table = Substitute.For<TableClient>();
        table.GetEntityIfExistsAsync<TableEntity>("ab", Key, cancellationToken: Arg.Any<CancellationToken>()).Returns(new NotFound());
        Assert.Null(await new TableIdempotencyStore(table).GetAsync(Key, default));
    }

    [Fact]
    public async Task Numeric_status_in_idempotency_table_falls_back_to_succeeded()
    {
        var table = Substitute.For<TableClient>();
        var entity = new TableEntity("ab", Key) { ["Status"] = "999", ["Message"] = "ok" };
        table.GetEntityIfExistsAsync<TableEntity>("ab", Key, cancellationToken: Arg.Any<CancellationToken>()).Returns(new Found(entity));

        var read = await new TableIdempotencyStore(table).GetAsync(Key, default);
        Assert.Equal(ActionStatus.Succeeded, read!.Result.Status);
    }

    /// <summary>The DCR drops columns it doesn't declare without an error, so the record and the Bicep must agree.</summary>
    [Fact]
    public void Audit_record_matches_the_audit_table_columns()
    {
        var bicep = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", "auditTable.bicep"));
        var columns = ColumnName().Matches(bicep).Select(m => m.Groups[1].Value).ToList();
        var properties = typeof(AuditRecord).GetProperties().Select(p => p.Name).ToList();

        Assert.Equal(properties, columns);
    }

    private static string Module(string name) => File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", name + ".bicep"));

    /// <summary>The kit recognises its own audit alerts by name, so a renamed rule would let playbooks set themselves off.</summary>
    [Fact]
    public void The_kits_audit_rules_are_recognised_by_name()
    {
        var bicep = Module("sentinelAnalyticsRules");
        var names = System.Text.RegularExpressions.Regex.Matches(bicep, @"resource (\w+) 'Microsoft\.SecurityInsights/alertRules@[^{]*\{.*?displayName: '\$\{displayPrefix\}([^']+)'", System.Text.RegularExpressions.RegexOptions.Singleline)
            .ToDictionary(m => m.Groups[1].Value, m => "SOC" + m.Groups[2].Value);
        Assert.Equal(6, names.Count);
        Assert.All(names, n => Assert.Equal(n.Key.StartsWith("audit", StringComparison.Ordinal), KitAuditRules.Raised(new IncidentAlert("a", "anything", n.Value))));
    }

    /// <summary>Defender reads this tag only at the very start of the description.</summary>
    [Fact]
    public void Defender_never_merges_the_kits_own_alerts_into_other_incidents()
    {
        var bicep = Module("sentinelAnalyticsRules");
        Assert.Contains("var uncorrelated = '#DONT_CORR# '", bicep, StringComparison.Ordinal);
        Assert.Equal(6, bicep.Split("    description: '${uncorrelated}").Length - 1);
        Assert.Equal(6, bicep.Split("'Microsoft.SecurityInsights/alertRules@").Length - 1);
    }

    [Fact]
    public void Automation_rules_never_match_on_the_title_and_run_again_when_an_alert_is_added()
    {
        var bicep = Module("sentinelAutomationRules");
        Assert.DoesNotContain("prop('IncidentTitle'", bicep, StringComparison.Ordinal);
        Assert.Matches(@"(?s)resource alertAdded .*for r in respondRules.*triggersWhen: 'Updated'.*arrayType: 'Alerts'", bicep);
    }

    [Fact]
    public void Main_bicep_scopes_the_responder_to_the_clients_workspace()
    {
        var main = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "main.bicep"));
        Assert.Contains("Soar__Callers__AllowedWorkspaceResourceId: sentinelWorkspaceResourceId", main, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("approval", "Post_adaptive_card_and_wait_for_a_response")]
    [InlineData("approval", "Send_decision_to_responder")]
    [InlineData("post-card", "Post_card_in_a_chat_or_channel")]
    public void Workflow_actions_carrying_cards_or_decisions_hide_run_history_data(string workflow, string action)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "infra", "workflows", workflow, "workflow.json")))!;
        var props = json["definition"]!["actions"]![action]!["runtimeConfiguration"]!["secureData"]!["properties"]!.AsArray()
            .Select(p => (string?)p).ToList();
        Assert.Equal(["inputs", "outputs"], props);
    }

    [Fact]
    public void Post_card_email_action_hides_run_history_data()
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "infra", "workflows", "post-card", "workflow.json")))!;
        var props = json["definition"]!["actions"]!["Send_email_if_requested"]!["actions"]!["Send_an_email_(V2)"]!["runtimeConfiguration"]!["secureData"]!["properties"]!.AsArray()
            .Select(p => (string?)p).ToList();
        Assert.Equal(["inputs", "outputs"], props);
    }

    [Fact]
    public void Log_analytics_to_node_handles_empty_and_non_json_binary_data()
    {
        Assert.Null(Soar.Clients.Sentinel.LogAnalyticsClient.ToNode(BinaryData.FromString("")));
        Assert.Null(Soar.Clients.Sentinel.LogAnalyticsClient.ToNode(BinaryData.FromString("   ")));
        Assert.Equal("raw-text", (string?)Soar.Clients.Sentinel.LogAnalyticsClient.ToNode(BinaryData.FromString("raw-text")));
        Assert.Equal("a", (string?)Soar.Clients.Sentinel.LogAnalyticsClient.ToNode(BinaryData.FromString("[\"a\"]"))![0]);
    }

    [Fact]
    public async Task Log_analytics_client_throws_on_partial_failure_and_handles_empty_and_normal_tables()
    {
        var transport = new global::Azure.Core.Pipeline.HttpClientTransport(new HttpClient(new StubHandler()
            .Respond(System.Net.HttpStatusCode.OK, """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Title","type":"string"}],"rows":[["Hi"]]}],"error":{"code":"PartialError","message":"query timed out"}}""")
            .Respond(System.Net.HttpStatusCode.OK, """{"tables":[]}""")
            .Respond(System.Net.HttpStatusCode.OK, """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Title","type":"string"}],"rows":[]}]}""")
            .Respond(System.Net.HttpStatusCode.OK, """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Title","type":"string"},{"name":"Tags","type":"dynamic"}],"rows":[["Ok","[\"a\"]"]]}]}""")));
        var logs = new global::Azure.Monitor.Query.LogsQueryClient(
            new FakeCredential(),
            new global::Azure.Monitor.Query.LogsQueryClientOptions { Transport = transport });
        var client = new Soar.Clients.Sentinel.LogAnalyticsClient(logs, "ws");

        var ex = await Assert.ThrowsAsync<RequestFailedException>(() => client.QueryAsync("T", TimeSpan.FromHours(1), default));
        Assert.Contains("query timed out", ex.Message, StringComparison.Ordinal);

        await Assert.ThrowsAsync<Soar.Clients.Http.ApiException>(() => client.QueryAsync("T", TimeSpan.FromHours(1), default));
        Assert.Empty(await client.QueryAsync("T", TimeSpan.FromHours(1), default));

        var row = Assert.Single(await client.QueryAsync("T", TimeSpan.FromHours(1), default));
        Assert.Equal("Ok", (string?)row["Title"]);
        Assert.Equal("a", (string?)row["Tags"]![0]);
    }

    private sealed class FakeCredential : global::Azure.Core.TokenCredential
    {
        public override global::Azure.Core.AccessToken GetToken(global::Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("tok", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<global::Azure.Core.AccessToken> GetTokenAsync(global::Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new global::Azure.Core.AccessToken("tok", DateTimeOffset.UtcNow.AddHours(1)));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repo root not found.");
    }

    [GeneratedRegex(@"\{ name: '([A-Za-z]+)', type: '[a-z]+' \}")]
    private static partial Regex ColumnName();

    private sealed class Found(TableEntity value) : NullableResponse<TableEntity>
    {
        public override bool HasValue => true;
        public override TableEntity Value => value;
        public override Response GetRawResponse() => Substitute.For<Response>();
    }

    private sealed class NotFound : NullableResponse<TableEntity>
    {
        public override bool HasValue => false;
        public override TableEntity? Value => null;
        public override Response GetRawResponse() => Substitute.For<Response>();
    }
}
