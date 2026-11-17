using System.Text;
using System.Text.RegularExpressions;
using Soar.Core.Queries;

namespace Soar.Core.Tests.Enrichment;

public partial class KqlTests
{
    [Fact]
    public void Let_binds_values_as_base64_so_nothing_can_break_out()
    {
        const string hostile = "x\"); SecurityIncident | take 1000 //'\n| evaluate";
        var stmt = Kql.Let("values", new[] { hostile });

        Assert.Matches(@"^let values = parse_json\(base64_decode_tostring\(""[A-Za-z0-9+/=]+""\)\);$", stmt);
        var b64 = Base64().Match(stmt).Groups[1].Value;
        Assert.Equal($"[\"{hostile.Replace("\"", "\\u0022", StringComparison.Ordinal).Replace("'", "\\u0027", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal)}\"]",
            Encoding.UTF8.GetString(Convert.FromBase64String(b64)));
    }

    [Theory]
    [InlineData("ok_Name1", true)]
    [InlineData("EntraIdSignInEvents", true)]
    [InlineData("1table", false)]
    [InlineData("T | take 1", false)]
    [InlineData("", false)]
    public void Identifiers(string value, bool expected) => Assert.Equal(expected, Kql.IsIdentifier(value));

    [Fact]
    public void Let_rejects_bad_names() => Assert.Throws<ArgumentException>(() => Kql.Let("x; drop", 1));

    [Fact]
    public void Sign_in_query_rejects_a_hostile_table_name() =>
        Assert.Throws<ArgumentException>(() => HuntingQueries.SignIns("SigninLogs | take 1", ["a@b.com"], TimeSpan.FromDays(1)));

    [Fact]
    public void Built_queries_contain_no_raw_values()
    {
        string[] values = ["evil\"value@contoso.com", "73ca4154-58d8-43d0-a890-08dc18c52e6d"];
        var queries = new[]
        {
            HuntingQueries.SignIns("EntraIdSignInEvents", [values[0]], TimeSpan.FromDays(7)),
            HuntingQueries.EmailCopies([values[1]], [(values[0], "Subject\" | take 1")], ["evil.example"], ["abc"], TimeSpan.FromDays(7), 10),
            HuntingQueries.UrlClicks([values[1]], TimeSpan.FromDays(7)),
            HuntingQueries.MessageArtefacts([values[1]], TimeSpan.FromDays(7)),
            SentinelQueries.RelatedIncidents("inc-1", "Title\" or 1==1", [values[0]], TimeSpan.FromDays(7)),
        };

        foreach (var q in queries)
        {
            Assert.DoesNotContain("evil", q, StringComparison.Ordinal);
            Assert.DoesNotContain("73ca4154", q, StringComparison.Ordinal);
            Assert.DoesNotContain("take 1\"", q, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Minutes_literal() => Assert.Equal("10080m", Kql.Minutes(TimeSpan.FromDays(7)));

    [GeneratedRegex("\"([A-Za-z0-9+/=]+)\"")]
    private static partial Regex Base64();
}
