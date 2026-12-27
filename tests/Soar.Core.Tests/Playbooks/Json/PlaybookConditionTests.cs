using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks.Json;

/// <summary>The rule that matters: missing data never makes a condition true, however it's written.</summary>
public class PlaybookConditionTests
{
    private static PlaybookCondition When(string json) =>
        PlaybookReader.Read($$"""
            { "id": "t-t", "name": "T", "description": "d", "owner": "o", "trigger": { "everyIncident": true },
              "steps": [ { "do": "revoke-sessions", "when": {{json}} } ] }
            """) is { Playbook: { } p } ? p.Steps[0].When! : throw new InvalidOperationException(json);

    private static readonly AccountEntity Alice = new(Kit.AliceUpn, Kit.AliceId);
    private static readonly AccountEntity Bob = new(Kit.BobUpn, null);

    private static UserEnrichment User(AccountEntity a, string? risk, string title = "Analyst", params string[] roles) =>
        new(a.TargetId, a.Upn!, a.Upn, "Finance", title, true, risk, roles);

    private static FactContext Context(params (AccountEntity Account, string? Risk)[] users) => new(new IncidentContext
    {
        IncidentArmId = Kit.IncidentArmId,
        Title = "Impossible travel",
        Severity = IncidentSeverity.Medium,
        Accounts = [.. users.Select(u => u.Account)],
        Enrichment = new IncidentEnrichment { Users = [.. users.Select(u => User(u.Account, u.Risk))], Sources = ["users"] },
    }, new SoarOptions());

    private static Verdict Eval(string json, FactContext context, bool every = false) => When(json).Evaluate(context, every).Verdict;

    [Theory]
    [InlineData("""{ "fact": "user.riskLevel", "is": "high" }""", "high", Verdict.Yes)]
    [InlineData("""{ "fact": "user.riskLevel", "is": "high" }""", "low", Verdict.No)]
    [InlineData("""{ "fact": "user.riskLevel", "is": "high" }""", null, Verdict.Unknown)]
    [InlineData("""{ "fact": "user.riskLevel", "isNot": "high" }""", null, Verdict.Unknown)]
    [InlineData("""{ "not": { "fact": "user.riskLevel", "is": "high" } }""", null, Verdict.Unknown)]
    [InlineData("""{ "fact": "user.riskLevel", "is": ["high", "medium"] }""", "medium", Verdict.Yes)]
    [InlineData("""{ "fact": "user.riskLevel", "atLeast": "medium" }""", "high", Verdict.Yes)]
    [InlineData("""{ "fact": "user.riskLevel", "atLeast": "medium" }""", "low", Verdict.No)]
    [InlineData("""{ "fact": "user.riskLevel", "atMost": "low" }""", "none", Verdict.Yes)]
    [InlineData("""{ "fact": "user.riskLevel", "atLeast": "none" }""", "hidden", Verdict.Unknown)]
    [InlineData("""{ "fact": "user.department", "contains": "fin" }""", "low", Verdict.Yes)]
    [InlineData("""{ "fact": "user.enabled", "is": true }""", "low", Verdict.Yes)]
    [InlineData("""{ "fact": "user.isAdmin", "is": false }""", "low", Verdict.Yes)]
    [InlineData("""{ "fact": "user.roles", "doesNotContain": "Global Administrator" }""", "low", Verdict.Yes)]
    [InlineData("""{ "fact": "incident.accountCount", "atMost": 1 }""", "low", Verdict.Yes)]
    public void One_condition(string json, string? risk, Verdict expected)
    {
        var context = Context((Alice, risk));
        Assert.Equal(expected, Eval(json, context with { Account = Alice }));
    }

    [Theory]
    // One decisive result settles it even if the other fact is missing.
    [InlineData("""[ { "fact": "incident.severity", "is": "Low" }, { "fact": "user.riskLevel", "is": "high" } ]""", Verdict.No)]
    [InlineData("""{ "anyOf": [ { "fact": "incident.severity", "is": "Medium" }, { "fact": "user.riskLevel", "is": "high" } ] }""", Verdict.Yes)]
    [InlineData("""[ { "fact": "incident.severity", "is": "Medium" }, { "fact": "user.riskLevel", "is": "high" } ]""", Verdict.Unknown)]
    [InlineData("""{ "anyOf": [ { "fact": "incident.severity", "is": "Low" }, { "fact": "user.riskLevel", "is": "high" } ] }""", Verdict.Unknown)]
    public void Combining_with_a_missing_fact(string json, Verdict expected)
    {
        var result = When(json).Evaluate(Context((Alice, null)) with { Account = Alice }, everyMustMatch: false);
        Assert.Equal(expected, result.Verdict);
        Assert.Equal(expected == Verdict.Unknown ? ["user.riskLevel"] : [], result.Missing);
    }

    [Fact]
    public void A_user_fact_on_another_kind_of_step_means_any_user()
    {
        var context = Context((Alice, "low"), (Bob, "high"));
        Assert.Equal(Verdict.Yes, Eval("""{ "fact": "user.riskLevel", "is": "high" }""", context));
        Assert.Equal(Verdict.No, Eval("""{ "fact": "user.riskLevel", "is": "medium" }""", context));
    }

    [Theory]
    [InlineData("""{ "fact": "user.riskLevel", "is": "low" }""")]
    [InlineData("""{ "fact": "user.riskLevel", "isNot": "high" }""")]
    [InlineData("""{ "not": { "fact": "user.riskLevel", "is": "high" } }""")]
    [InlineData("""{ "not": { "anyOf": [ { "fact": "user.riskLevel", "is": "high" }, { "fact": "user.riskLevel", "is": "medium" } ] } }""")]
    public void When_every_user_must_match_one_risky_user_is_enough_to_stop(string safe)
    {
        Assert.Equal(Verdict.No, Eval(safe, Context((Alice, "low"), (Bob, "high")), every: true));
        Assert.Equal(Verdict.Yes, Eval(safe, Context((Alice, "low"), (Bob, "low")), every: true));
        Assert.Equal(Verdict.Unknown, Eval(safe, Context((Alice, "low"), (Bob, null)), every: true));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void With_no_user_on_the_incident_a_user_fact_is_unknown(bool every)
    {
        Assert.Equal(Verdict.Unknown, Eval("""{ "fact": "user.riskLevel", "isNot": "high" }""", Context(), every));
        Assert.Equal(Verdict.Unknown, Eval("""{ "not": { "fact": "user.riskLevel", "is": "high" } }""", Context(), every));
    }

    [Fact]
    public void Lookup_columns_compare_as_numbers_when_they_are_numbers()
    {
        static FactContext With(string value) => new(new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            Enrichment = new IncidentEnrichment { Lookups = [new LookupResult("mfa", 1, new Dictionary<string, string> { ["Prompts"] = value }, [])] },
        }, new SoarOptions());
        var condition = PlaybookReader.Read("""
            { "id": "t-t", "name": "T", "description": "d", "owner": "o", "trigger": { "everyIncident": true },
              "lookups": [ { "name": "mfa", "source": "sentinel", "query": "SigninLogs | count" } ],
              "steps": [ { "do": "revoke-sessions", "when": { "fact": "lookup.mfa.Prompts", "atLeast": 9 } } ] }
            """).Playbook!.Steps[0].When!;

        // As text "10" sorts before "9".
        Assert.Equal(Verdict.Yes, condition.Evaluate(With("10"), false).Verdict);
        Assert.Equal(Verdict.No, condition.Evaluate(With("2"), false).Verdict);
        Assert.Equal(Verdict.Unknown, condition.Evaluate(With("lots"), false).Verdict);
        // Numbers that overflow double to Infinity aren't finite and must fail closed as Unknown.
        Assert.Equal(Verdict.Unknown, condition.Evaluate(With(new string('9', 400)), false).Verdict);
    }
}
