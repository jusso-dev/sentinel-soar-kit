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
            SentinelQueries.RelatedIncidents("inc-1", ["Title\" or 1==1"], [values[0]], TimeSpan.FromDays(7)),
        };

        foreach (var q in queries)
        {
            Assert.DoesNotContain("evil", q, StringComparison.Ordinal);
            Assert.DoesNotContain("73ca4154", q, StringComparison.Ordinal);
            Assert.DoesNotContain("take 1\"", q, StringComparison.Ordinal);
        }
    }

    // KQL keywords can't be let names ("let title = ..." fails to parse; found against a real workspace).
    private static readonly HashSet<string> KqlKeywords = new(StringComparer.Ordinal)
    {
        "title", "where", "project", "extend", "summarize", "join", "union", "let", "by", "on", "kind", "with",
        "as", "and", "or", "not", "in", "has", "contains", "between", "print", "range", "sort", "order", "take",
        "limit", "top", "count", "distinct", "evaluate", "parse", "render", "set", "datatable", "materialize",
        "facet", "invoke", "lookup", "search", "find", "mv-expand", "declare", "alias", "restrict", "access", "to",
        "typeof", "true", "false", "null", "toscalar", "pattern",
    };

    [Fact]
    public void Built_queries_use_no_kql_keyword_as_a_let_name()
    {
        string[] values = ["a@contoso.com"];
        var queries = new[]
        {
            HuntingQueries.SignIns("EntraIdSignInEvents", values, TimeSpan.FromDays(7)),
            HuntingQueries.EmailCopies(values, [(values[0], "s")], ["evil.example"], ["abc"], TimeSpan.FromDays(7), 10),
            HuntingQueries.UrlClicks(values, TimeSpan.FromDays(7)),
            HuntingQueries.MessageArtefacts(values, TimeSpan.FromDays(7)),
            HuntingQueries.FilePrevalence(values, TimeSpan.FromDays(30)),
            HuntingQueries.AttachmentOpens(values, TimeSpan.FromDays(7)),
            SentinelQueries.RelatedIncidents("inc-1", ["t"], values, TimeSpan.FromDays(7)),
            SentinelQueries.AlertEntities(values, TimeSpan.FromDays(14)),
        };

        foreach (var q in queries)
        {
            foreach (Match m in LetName().Matches(q))
            {
                Assert.DoesNotContain(m.Groups[1].Value, KqlKeywords);
            }
        }
    }

    [GeneratedRegex(@"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=")]
    private static partial Regex LetName();

    [Fact]
    public void Email_copies_and_related_incidents_normalize_join_keys_case_insensitively()
    {
        var emailQuery = HuntingQueries.EmailCopies(["73CA4154-58D8-43D0-A890-08DC18C52E6D"], [], ["evil.example"], [], TimeSpan.FromHours(24), 0);
        Assert.Contains("project _msgId = tolower(NetworkMessageId) | distinct _msgId", emailQuery, StringComparison.Ordinal);
        Assert.Contains("by _msgId = tolower(NetworkMessageId), _rcpt = tolower(RecipientEmailAddress)", emailQuery, StringComparison.Ordinal);
        Assert.Contains("join kind=leftanti removed on _msgId, _rcpt", emailQuery, StringComparison.Ordinal);
        Assert.Contains("| take 1", emailQuery, StringComparison.Ordinal);

        var relatedQuery = SentinelQueries.RelatedIncidents("INC-1", ["Alert"], ["alice@contoso.com"], TimeSpan.FromDays(7));
        Assert.Contains("tolower(IncidentName) != tolower(tostring(self))", relatedQuery, StringComparison.Ordinal);
        Assert.Contains("join kind=leftouter sharing on _alertId", relatedQuery, StringComparison.Ordinal);
        Assert.Contains("join kind=leftouter sameKind on _alertId", relatedQuery, StringComparison.Ordinal);
    }

    /// <summary>
    /// Since 1 July 2026 an analytics rule's account entity holds the UPN prefix in Name and the domain in UPNSuffix.
    /// An account with no AadUserId must still match on Name@UPNSuffix, a Name that already holds the full UPN must
    /// not get the suffix twice, and every identifier is compared rather than only the first one present.
    /// </summary>
    [Fact]
    public void Related_incidents_match_accounts_by_upn_prefix_and_suffix()
    {
        var query = SentinelQueries.RelatedIncidents("inc-1", ["Alert"], ["alice@contoso.com"], TimeSpan.FromDays(7));
        Assert.Contains("tostring(entity.UserPrincipalName)", query, StringComparison.Ordinal);
        Assert.Contains("extend _name = tostring(entity.Name), _suffix = tostring(entity.UPNSuffix)", query, StringComparison.Ordinal);
        Assert.Contains("""iff(isnotempty(_name) and isnotempty(_suffix), iff(_name contains "@", _name, strcat(_name, "@", _suffix)), "")""", query, StringComparison.Ordinal);
        Assert.Contains("mv-expand v = _candidates to typeof(string)", query, StringComparison.Ordinal);
        Assert.DoesNotContain("coalesce(tostring(entity.AadUserId)", query, StringComparison.Ordinal);
    }

    /// <summary>Undo is a "Manual remediation" too, and after it the mail is in the inbox again.</summary>
    [Fact]
    public void Mail_in_the_junk_folder_or_put_back_in_the_inbox_isnt_removed()
    {
        var query = HuntingQueries.EmailCopies(["73CA4154-58D8-43D0-A890-08DC18C52E6D"], [], [], [], TimeSpan.FromHours(24), 5);
        var removed = query[query.IndexOf("let removed", StringComparison.Ordinal)..query.IndexOf("EmailEvents\n", StringComparison.Ordinal)];
        Assert.Contains("ActionType in~ (", removed, StringComparison.Ordinal);
        Assert.Matches(@"summarize arg_max\(Timestamp, Action\)[^|]*\| where not\(Action has_any \(""inbox"", ""junk""\)\)", removed);
        Assert.Contains("""DeliveryAction in~ ("Delivered", "Junked")""", query, StringComparison.Ordinal);
    }

    [Fact]
    public void An_attachment_without_a_hash_counts_as_not_checked()
    {
        var query = HuntingQueries.MessageArtefacts(["73CA4154-58D8-43D0-A890-08DC18C52E6D"], TimeSpan.FromHours(24));
        Assert.Contains("""(files | where isempty(SHA256) | project Kind = "unlisted", Value = "attachments")""", query, StringComparison.Ordinal);
        Assert.Contains("""(links | where isempty(Url) | project Kind = "unlisted", Value = "links")""", query, StringComparison.Ordinal);
    }

    [Fact]
    public void Minutes_literal() => Assert.Equal("10080m", Kql.Minutes(TimeSpan.FromDays(7)));

    [GeneratedRegex("\"([A-Za-z0-9+/=]+)\"")]
    private static partial Regex Base64();
}
