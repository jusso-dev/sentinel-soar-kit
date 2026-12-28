using System.Net;
using System.Net.Http.Headers;
using Azure;
using Azure.Data.Tables;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Soar.Clients.Azure;
using Soar.Clients.Content;
using Soar.Clients.Defender;
using Soar.Clients.Http;
using Soar.Clients.Sentinel;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Clients.Tests;

/// <summary>How merged playbooks reach a running responder, and what happens when storage or the bundle is bad.</summary>
public sealed class BlobPlaybookSourceTests : IDisposable
{
    private readonly StubHandler _stub = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero));
    private readonly BlobPlaybookSource _source;

    public BlobPlaybookSourceTests() => _source = new(() => new HttpClient(_stub, disposeHandler: false), new Uri("https://st.blob.core.windows.net/soar-content/playbooks.json"),
        Kit.TenantId, TimeSpan.FromMinutes(1), _time, NullLogger<BlobPlaybookSource>.Instance);

    private static string Bundle(string commit, string id = "one-one", string tenant = Kit.TenantId) => $$"""
        { "formatVersion": 1, "client": "acme", "tenantId": "{{tenant}}", "commit": "{{commit}}", "playbooks": [ { "mode": "DryRun", "definition":
          { "id": "{{id}}", "name": "N", "description": "D", "owner": "O", "trigger": { "everyIncident": true }, "steps": [ { "do": "revoke-sessions" } ] } } ] }
        """;

    private void Ok(string bundle, string etag = "\"v1\"") => _stub.Respond(HttpStatusCode.OK, bundle, r => r.Headers.ETag = new EntityTagHeaderValue(etag));

    [Fact]
    public async Task A_merged_change_goes_live_within_a_minute_without_a_restart()
    {
        Ok(Bundle("c1"));
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);
        Assert.Single(_stub.Requests);

        _time.Advance(TimeSpan.FromSeconds(61));
        _stub.Respond(HttpStatusCode.NotModified);
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);

        _time.Advance(TimeSpan.FromSeconds(61));
        Ok(Bundle("c2", "two-two"), "\"v2\"");
        var set = await _source.GetAsync(default);
        Assert.Equal(("c2", "two-two"), (set.Commit, Assert.Single(set.Playbooks).Definition.Id));
        Assert.Equal(3, _stub.Requests.Count);
    }

    [Theory]
    [InlineData("storage down")]
    [InlineData("broken bundle")]
    [InlineData("another tenant's bundle")]
    [InlineData("network error")]
    public async Task Keeps_the_last_good_playbooks(string problem)
    {
        Ok(Bundle("c1"));
        await _source.GetAsync(default);
        _time.Advance(TimeSpan.FromMinutes(2));
        switch (problem)
        {
            case "storage down": _stub.Respond(HttpStatusCode.ServiceUnavailable); break;
            case "broken bundle": Ok("{ oops"); break;
            case "another tenant's bundle": Ok(Bundle("evil", tenant: "99999999-aaaa-bbbb-cccc-1234567890ab")); break;
            default: break; // No scripted response: the handler throws.
        }

        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);
        // And doesn't ask again straight away.
        var asked = _stub.Requests.Count;
        await _source.GetAsync(default);
        Assert.Equal(asked, _stub.Requests.Count);
    }

    [Fact]
    public async Task A_cold_start_with_no_copy_fails_so_the_caller_retries()
    {
        _stub.Respond(HttpStatusCode.Forbidden);
        await Assert.ThrowsAsync<PlaybooksUnavailableException>(() => _source.GetAsync(default));

        // The next call tries again rather than waiting out the refresh time.
        Ok(Bundle("c1"));
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);
    }

    [Fact]
    public async Task Nothing_published_means_no_playbooks_not_an_error()
    {
        _stub.Respond(HttpStatusCode.NotFound);
        Assert.Empty((await _source.GetAsync(default)).Playbooks);
    }

    [Fact]
    public async Task Removing_the_bundle_stops_its_playbooks()
    {
        Ok(Bundle("c1"));
        await _source.GetAsync(default);
        _time.Advance(TimeSpan.FromMinutes(2));
        _stub.Respond(HttpStatusCode.NotFound);
        Assert.Empty((await _source.GetAsync(default)).Playbooks);
    }

    [Fact]
    public async Task Oversized_chunked_bundle_keeps_the_last_good_playbooks()
    {
        Ok(Bundle("c1"));
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);

        _time.Advance(TimeSpan.FromMinutes(2));
        _stub.Respond(HttpStatusCode.OK, "", r => r.Content = new ChunkedStreamContent(PlaybookBundle.MaxBytes + 1024));
        Assert.Equal("c1", (await _source.GetAsync(default)).Commit);
    }

    private sealed class ChunkedStreamContent(int totalBytes) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            throw new NotSupportedException();

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new MemoryStream(new byte[totalBytes]));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    public void Dispose() => _source.Dispose();
}

public class TableActionHistoryTests
{
    private readonly TableClient _table = Substitute.For<TableClient>();
    private static readonly DateTimeOffset Now = new(2026, 11, 17, 1, 30, 0, TimeSpan.Zero);

    [Fact]
    public async Task Undo_records_round_trip_and_are_removed_by_the_same_key()
    {
        TableEntity? stored = null;
        _table.UpsertEntityAsync(Arg.Do<TableEntity>(e => stored = e), TableUpdateMode.Replace, Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        var history = new TableActionHistory(_table);
        var record = new ActionRecord(Kit.IncidentArmId, ActionNames.SoftDeleteEmail, "m1", "ext", "c", new Dictionary<string, string> { ["recipients"] = "a@contoso.com" }, "key1", Now);
        await history.AddAsync(record, default);

        Assert.StartsWith("undo-", stored!.PartitionKey, StringComparison.Ordinal);
        Assert.Equal("key1", stored.RowKey);
        _table.QueryAsync<TableEntity>(Arg.Is<string>(f => f.Contains(stored.PartitionKey, StringComparison.Ordinal)), cancellationToken: Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<TableEntity>.FromPages([Page<TableEntity>.FromValues([stored], null, Substitute.For<Response>())]));

        var back = Assert.Single(await history.ListAsync(Kit.IncidentArmId.ToUpperInvariant(), default));
        Assert.Equal((record.ActionName, record.TargetId, record.ExternalId, record.Key, record.At), (back.ActionName, back.TargetId, back.ExternalId, back.Key, back.At));
        Assert.Equal("a@contoso.com", back.Parameters!["recipients"]);

        await history.RemoveAsync(back, default);
        await _table.Received(1).DeleteEntityAsync(stored.PartitionKey, "key1", ETag.All, Arg.Any<CancellationToken>());
    }

    /// <summary>1,000 mailboxes is the most <c>phishing.maxCopies</c> allows, and more than one 32K text column holds.</summary>
    [Fact]
    public async Task The_biggest_email_removal_can_still_be_undone()
    {
        TableEntity? stored = null;
        _table.UpsertEntityAsync(Arg.Do<TableEntity>(e => stored = e), TableUpdateMode.Replace, Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        var history = new TableActionHistory(_table);
        var recipients = string.Join(',', Enumerable.Range(0, 1000).Select(i => $"firstname.lastname+{i:D4}@subsidiary.contoso.com"));
        await history.AddAsync(new ActionRecord(Kit.IncidentArmId, ActionNames.SoftDeleteEmail, "m1", "ext", "c", new Dictionary<string, string> { ["recipients"] = recipients }, "key1", Now), default);

        var text = stored!.Where(c => c.Key.StartsWith("Record", StringComparison.Ordinal)).Select(c => Assert.IsType<string>(c.Value)).ToList();
        Assert.True(text.Count > 1);
        Assert.All(text, t => Assert.InRange(t.Length, 1, 32_768));

        _table.QueryAsync<TableEntity>(Arg.Any<string>(), cancellationToken: Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<TableEntity>.FromPages([Page<TableEntity>.FromValues([stored!], null, Substitute.For<Response>())]));
        Assert.Equal(recipients, Assert.Single(await history.ListAsync(Kit.IncidentArmId, default)).Parameters!["recipients"]);
    }

    [Fact]
    public async Task Run_counts_go_up_and_retry_when_another_run_got_there_first()
    {
        var entity = new TableEntity("runs", "travel_2026111701") { ["Count"] = 4, ETag = new ETag("e") };
        _table.GetEntityIfExistsAsync<TableEntity>("runs", "travel_2026111701", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(_ => new Found(new TableEntity(entity)));
        _table.UpdateEntityAsync(Arg.Any<TableEntity>(), Arg.Any<ETag>(), TableUpdateMode.Replace, Arg.Any<CancellationToken>())
            .Returns(_ => { entity["Count"] = 5; throw new RequestFailedException(412, "changed"); }, _ => Substitute.For<Response>());

        Assert.Equal(6, await new TableActionHistory(_table).CountAsync("travel", Now, default));
    }

    [Fact]
    public async Task Run_counts_give_up_rather_than_guess()
    {
        _table.GetEntityIfExistsAsync<TableEntity>("runs", Arg.Any<string>(), cancellationToken: Arg.Any<CancellationToken>()).Returns(_ => new Found(new TableEntity("runs", "x") { ["Count"] = 1 }));
        _table.UpdateEntityAsync(Arg.Any<TableEntity>(), Arg.Any<ETag>(), TableUpdateMode.Replace, Arg.Any<CancellationToken>()).ThrowsAsync(new RequestFailedException(412, "changed"));
        await Assert.ThrowsAsync<RequestFailedException>(() => new TableActionHistory(_table).CountAsync("travel", Now, default));
    }

    private sealed class Found(TableEntity value) : NullableResponse<TableEntity>
    {
        public override bool HasValue => true;
        public override TableEntity Value => value;
        public override Response GetRawResponse() => Substitute.For<Response>();
    }
}

public class TableAlertLedgerTests
{
    private readonly TableClient _table = Substitute.For<TableClient>();
    private static readonly DateTimeOffset Until = new(2026, 11, 17, 5, 0, 0, TimeSpan.Zero);

    private readonly List<TableEntity> _rows = [];

    public TableAlertLedgerTests()
    {
        _table.UpsertEntityAsync(Arg.Do<TableEntity>(e => { lock (_rows) { _rows.Add(e); } }), TableUpdateMode.Replace, Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());
        _table.QueryAsync<TableEntity>(Arg.Any<string>(), cancellationToken: Arg.Any<CancellationToken>())
            .Returns(c => AsyncPageable<TableEntity>.FromPages([Page<TableEntity>.FromValues([.. _rows.Where(r => c.Arg<string>().Contains($"'{r.PartitionKey}'", StringComparison.Ordinal))], null, Substitute.For<Response>())]));
    }

    [Fact]
    public async Task Alerts_round_trip_whatever_the_case_of_their_id()
    {
        var ledger = new TableAlertLedger(_table);
        var alerts = Enumerable.Range(0, 25).Select(i => new HandledAlert($"alert-{i}", "respond-user", Kit.IncidentArmId, "inst", "corr")).ToArray();
        await ledger.AddAsync(alerts, default);

        Assert.Equal(25, _rows.Select(r => r.PartitionKey).Distinct().Count());
        Assert.Equal(alerts, (await ledger.FindAsync([.. alerts.Select(a => a.AlertId.ToUpperInvariant())], default)).OrderBy(a => int.Parse(a.AlertId[6..], System.Globalization.CultureInfo.InvariantCulture)));
        Assert.Empty(await ledger.FindAsync(["alert-99"], default));
        Assert.Empty(await ledger.FindAsync([], default));
    }

    /// <summary>Undo needs the correlation ID of both attempts, so the second mustn't overwrite the first.</summary>
    [Fact]
    public async Task A_run_started_again_keeps_both_rows()
    {
        var ledger = new TableAlertLedger(_table);
        var first = new HandledAlert("a", "respond-user", Kit.IncidentArmId, "inst", "one");
        await ledger.AddAsync([first], default);
        await ledger.AddAsync([first with { CorrelationId = "two" }], default);
        Assert.Equal(2, _rows.Select(r => r.RowKey).Distinct().Count());
        // Table Storage refuses these characters in a key.
        Assert.All(_rows, r => Assert.Equal(-1, (r.PartitionKey + r.RowKey).IndexOfAny(['/', '\\', '#', '?'])));
    }

    [Fact]
    public async Task What_approvers_were_asked_round_trips()
    {
        var ledger = new TableAlertLedger(_table);
        await ledger.SetAskedAsync("abcdef", new Lease("inst", Until), default);
        var row = Assert.Single(_rows);
        Assert.Equal(("asked-ab", "abcdef"), (row.PartitionKey, row.RowKey));

        _table.GetEntityIfExistsAsync<TableEntity>("asked-ab", "abcdef", cancellationToken: Arg.Any<CancellationToken>()).Returns(new Maybe(row));
        _table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns<Task<Response>>(_ => throw new RequestFailedException(409, "exists"));
        _table.UpdateEntityAsync(Arg.Any<TableEntity>(), Arg.Any<ETag>(), TableUpdateMode.Replace, Arg.Any<CancellationToken>()).Returns(Substitute.For<Response>());

        // Another run has to wait until it runs out. The same run doesn't.
        Assert.Equal(new Lease("inst", Until), await ledger.TryAskAsync("abcdef", new Lease("other", Until.AddHours(4)), Until.AddMinutes(-1), default));
        await _table.DidNotReceive().UpdateEntityAsync(Arg.Any<TableEntity>(), Arg.Any<ETag>(), Arg.Any<TableUpdateMode>(), Arg.Any<CancellationToken>());
        Assert.Null(await ledger.TryAskAsync("abcdef", new Lease("inst", Until.AddHours(4)), Until.AddMinutes(-1), default));
        Assert.Null(await ledger.TryAskAsync("abcdef", new Lease("other", Until.AddHours(4)), Until.AddMinutes(1), default));
    }

    /// <summary>Two runs find an expired lease at the same moment. The one whose replace is refused has to look again.</summary>
    [Fact]
    public async Task Losing_a_race_for_an_expired_lease_isnt_winning_it()
    {
        var ledger = new TableAlertLedger(_table);
        TableEntity Row(string owner, DateTimeOffset until) => new("asked-ab", "abcdef") { ["Owner"] = owner, ["Until"] = until };
        _table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns<Task<Response>>(_ => throw new RequestFailedException(409, "exists"));
        _table.GetEntityIfExistsAsync<TableEntity>("asked-ab", "abcdef", cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new Maybe(Row("old", Until.AddHours(-1))), new Maybe(Row("winner", Until)));
        _table.UpdateEntityAsync(Arg.Any<TableEntity>(), Arg.Any<ETag>(), TableUpdateMode.Replace, Arg.Any<CancellationToken>())
            .Returns<Task<Response>>(_ => throw new RequestFailedException(412, "changed"));

        Assert.Equal("winner", (await ledger.TryAskAsync("abcdef", new Lease("loser", Until), Until.AddMinutes(-5), default))!.Owner);
    }

    [Fact]
    public async Task An_alert_goes_to_the_first_run_that_claims_it()
    {
        var ledger = new TableAlertLedger(_table);
        var taken = new HandledAlert("a", "respond-user", Kit.IncidentArmId, "first", "one");
        _table.AddEntityAsync(Arg.Any<TableEntity>(), Arg.Any<CancellationToken>()).Returns(c =>
        {
            var e = c.Arg<TableEntity>();
            lock (_rows)
            {
                if (_rows.Any(r => r.PartitionKey == e.PartitionKey && r.RowKey == e.RowKey))
                {
                    throw new RequestFailedException(409, "exists");
                }

                _rows.Add(e);
            }

            return Task.FromResult(Substitute.For<Response>());
        });
        _table.GetEntityIfExistsAsync<TableEntity>(Arg.Any<string>(), Arg.Any<string>(), cancellationToken: Arg.Any<CancellationToken>())
            .Returns(c => new Maybe(_rows.FirstOrDefault(r => r.PartitionKey == c.ArgAt<string>(0) && r.RowKey == c.ArgAt<string>(1))));

        Assert.Equal([taken], await ledger.ClaimAsync([taken], default));
        var later = taken with { InstanceId = "second", CorrelationId = "two" };
        Assert.Equal(["b"], (await ledger.ClaimAsync([later, later with { AlertId = "b" }], default)).Select(a => a.AlertId));
        // The SDK sends an insert again when it loses the answer, and then finds its own row.
        Assert.Equal([taken], await ledger.ClaimAsync([taken], default));
        // A run that never started after its claim is found, so the next trigger can start it.
        Assert.Equal("first", Assert.Single(await ledger.FindAsync(["a"], default)).InstanceId);
    }

    private sealed class Maybe(TableEntity? value) : NullableResponse<TableEntity>
    {
        public override bool HasValue => value is not null;
        public override TableEntity? Value => value;
        public override Response GetRawResponse() => Substitute.For<Response>();
    }
}

public class NewResponseCallTests
{
    private readonly StubHandler _stub = new();

    [Fact]
    public async Task Defender_calls_match_the_documented_shape()
    {
        var client = new DefenderClient(_stub.Client("https://api.security.microsoft.com/api/"));
        for (var i = 0; i < 3; i++)
        {
            _stub.Respond(HttpStatusCode.Created, """{"id":"ma-1","status":"Pending"}""");
        }

        await client.RestrictCodeExecutionAsync("m1", "why", default);
        await client.UnrestrictCodeExecutionAsync("m1", "why", default);
        await client.StopAndQuarantineFileAsync("m1", "87662bc3d60e4200ceaf7aae249d1c343f4b83c9", "why", default);

        Assert.Equal(["restrictCodeExecution", "unrestrictCodeExecution", "StopAndQuarantineFile"], _stub.Requests.Select(r => r.Url.Split('/')[^1]));
        Assert.Equal("""{"Comment":"why","Sha1":"87662bc3d60e4200ceaf7aae249d1c343f4b83c9"}""", _stub.Requests[2].Body);
    }

    [Fact]
    public async Task Incident_task_is_a_put_with_a_fixed_id()
    {
        _stub.Respond(HttpStatusCode.Created, "{}");
        var id = Guid.Parse("4bb36b7b-26ff-4d1c-9cbe-0d8ab3da0014");
        await Writer.AddTaskAsync(Kit.IncidentArmId, id, "Call the user", "Now", default);

        var (method, url, body) = Assert.Single(_stub.Requests);
        Assert.Equal(HttpMethod.Put, method);
        Assert.EndsWith($"/Incidents/a1b2c3d4-0001-4000-8000-000000000001/tasks/{id}?api-version=2025-09-01", url, StringComparison.Ordinal);
        Assert.Equal("""{"properties":{"title":"Call the user","description":"Now","status":"New"}}""", body);
    }

    [Theory]
    [InlineData("""{"objectId":null,"email":null}""", true)]
    [InlineData("""{"objectId":"someone"}""", false)]
    public async Task Assigning_leaves_an_existing_owner_alone(string owner, bool assigns)
    {
        _stub.Respond(HttpStatusCode.OK, $$$"""{"etag":"e","properties":{"title":"t","severity":"High","status":"New","owner":{{{owner}}}}}""");
        _stub.Respond(HttpStatusCode.OK, "{}");
        Assert.Equal(assigns, await Writer.AssignIfUnownedAsync(Kit.IncidentArmId, new DirectoryUser("id-1", "a@contoso.com", true, "A"), default));
        Assert.Equal(assigns ? 2 : 1, _stub.Requests.Count);
    }

    [Fact]
    public async Task Severity_changes_keep_the_rest_of_the_incident()
    {
        _stub.Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"title":"t","severity":"Low","status":"Active","labels":[{"labelName":"x"}]}}""");
        _stub.Respond(HttpStatusCode.OK, "{}");
        await Writer.SetSeverityAsync(Kit.IncidentArmId, IncidentSeverity.High, default);
        Assert.Equal("""{"etag":"e","properties":{"title":"t","severity":"High","status":"Active","labels":[{"labelName":"x"}]}}""", _stub.Requests[1].Body);
    }

    [Fact]
    public async Task Reads_what_became_of_an_incident()
    {
        _stub.Respond(HttpStatusCode.OK, """{"etag":"e","properties":{"status":"Closed","classification":"FalsePositive","classificationComment":"checked","labels":[{"labelName":"x"},{"labelName":"Redirected"}]}}""");
        _stub.Respond(HttpStatusCode.OK, """{"properties":{"status":"New"}}""");
        _stub.Respond(HttpStatusCode.OK, "{}");

        var closed = await Writer.GetStateAsync(Kit.IncidentArmId, default);
        Assert.Equal(("Closed", "FalsePositive", "checked"), (closed.Status, closed.Classification, closed.ClassificationComment));
        Assert.Equal(["x", "Redirected"], closed.Labels);

        var open = await Writer.GetStateAsync(Kit.IncidentArmId, default);
        Assert.Equal(("New", null, null, 0), (open.Status, open.Classification, open.ClassificationComment, open.Labels.Count));
        await Assert.ThrowsAsync<ApiException>(() => Writer.GetStateAsync(Kit.IncidentArmId, default));
        Assert.All(_stub.Requests, r => Assert.Equal(HttpMethod.Get, r.Method));
    }

    private SentinelIncidentWriter Writer => new(_stub.Client("https://management.azure.com/"), "2025-09-01");
}
