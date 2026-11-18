using System.Text.RegularExpressions;
using Azure;
using Azure.Data.Tables;
using NSubstitute;
using Soar.Clients.Azure;
using Soar.Core.Audit;
using Soar.Core.Model;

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

        await store.SetAsync(Key, new ActionResult(ActionStatus.Succeeded, "Account disabled.", "ext-1", null), default);

        Assert.NotNull(stored);
        Assert.Equal(("ab", Key), (stored!.PartitionKey, stored.RowKey));
        table.GetEntityIfExistsAsync<TableEntity>("ab", Key, cancellationToken: Arg.Any<CancellationToken>())
            .Returns(new Found(stored));

        var read = await store.GetAsync(Key, default);

        Assert.Equal(new ActionResult(ActionStatus.Succeeded, "Account disabled.", "ext-1", null), read);
    }

    [Fact]
    public async Task Missing_idempotency_record_is_null()
    {
        var table = Substitute.For<TableClient>();
        table.GetEntityIfExistsAsync<TableEntity>("ab", Key, cancellationToken: Arg.Any<CancellationToken>()).Returns(new NotFound());
        Assert.Null(await new TableIdempotencyStore(table).GetAsync(Key, default));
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
