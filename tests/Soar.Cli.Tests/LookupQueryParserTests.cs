using Kusto.Language;
using Kusto.Language.Syntax;
using Soar.Core.Playbooks;

namespace Soar.Cli.Tests;

/// <summary>
/// The responder checks a lookup's KQL without Microsoft's parser, so this holds that check to what the parser says. Every
/// query here that reaches past the tenant's own tables has to be refused, however it's written.
/// </summary>
public class LookupQueryParserTests
{
    private static readonly HashSet<string> Outside = new(StringComparer.OrdinalIgnoreCase)
    {
        "cluster", "database", "workspace", "resource", "app", "adx", "arg", "external_table", "stored_query_result",
    };

    public static TheoryData<string> Reaching() =>
    [
        "workspace('x').SigninLogs",
        "WORKSPACE ('x').SigninLogs",
        "resource('/subscriptions/x').SigninLogs",
        "app('x').requests",
        "cluster('x').database('y').T",
        "['workspace']('x').SigninLogs",
        "[\"resource\"] ('x').SigninLogs",
        "T | union (['database']('y').T)",
        "let w = workspace('x'); w.T",
        "let f = () { workspace('x').T }; f",
        "workspace // why\n ('x').T",
        // A comment that ends where nobody can see it.
        "T //\u2028| union workspace('x').T",
        // Spaces nobody can see.
        "workspace\u200b('x').T",
        "workspace\ufeff('x').T",
        "['workspace']\u180e('x').T",
        // Text that ends sooner than it seems to.
        "T | where a == @'c:\\' | union workspace('x').T",
        "T | where a == h@\"c:\\\" | union workspace(\"x\").T",
        "T | where a == 'it\\'s' | union workspace('x').T",
        "T | where a == @'it''s' | union workspace('x').T",
        "T | where a == '' | union workspace('x').T",
        "print a = ```x``` | union workspace('x').T",
        "print a = ~~~x~~~ | union workspace('x').T",
        "T | extend a = '``', b = '``' | union workspace('x').T",
    ];

    [Theory]
    [MemberData(nameof(Reaching))]
    public void What_the_parser_sees_reaching_outside_is_refused(string query)
    {
        var code = KustoCode.Parse(query);
        Assert.DoesNotContain(code.GetDiagnostics(), d => d.Severity == "Error");
        var calls = new List<string>();
        SyntaxElement.WalkNodes(code.Syntax, n =>
        {
            if (n is FunctionCallExpression call)
            {
                calls.Add(call.Name.SimpleName);
            }
        });
        Assert.Contains(calls, Outside.Contains);
        Assert.NotEmpty(LookupQuery.Check(query));
    }

    [Fact]
    public void A_query_the_parser_falls_over_on_is_reported_like_any_other_mistake()
    {
        Assert.ThrowsAny<ArgumentException>(() => KustoCode.Parse("T | where a == h{x\r}("));
        var file = PlaybookRepo.ReadPlaybook("playbooks/a-a.json", $$"""
            {"id":"a-a","name":"A","description":"d","owner":"o","trigger":{"everyIncident":true},"steps":[{"do":"revoke-sessions"}],
             "lookups":[{"name":"q","source":"sentinel","query":"T | where a == h{x\r}("}]}
            """);
        Assert.Contains(file.Issues, i => !i.IsWarning && i.Message.StartsWith("The KQL can't be read", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("T | where a == @'say ''workspace(1)'' twice' | count")]
    [InlineData("T | where a == 'it\\'s workspace(1)' | count")]
    [InlineData("T | where a == \"c:\\\\\" | extend b = \"workspace(1)\"")]
    [InlineData("T | where a == h@'c:\\workspace(1)\\' // workspace(1)")]
    [InlineData("T\r\n| extend\ta = bag['resource'], b = list[0] in (1, 2)\r\n| where ['odd name'] has_any ('x', 'y')")]
    public void Ordinary_queries_are_not(string query)
    {
        Assert.DoesNotContain(KustoCode.Parse(query).GetDiagnostics(), d => d.Severity == "Error");
        Assert.Empty(LookupQuery.Check(query));
    }
}
