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

    [Theory]
    [InlineData(ConditionOperator.Is)]
    [InlineData(ConditionOperator.IsNot)]
    [InlineData(ConditionOperator.Contains)]
    [InlineData(ConditionOperator.DoesNotContain)]
    [InlineData(ConditionOperator.AtLeast)]
    [InlineData(ConditionOperator.AtMost)]
    public void Programmatic_condition_with_empty_values_fails_closed(ConditionOperator op)
    {
        var context = Context((Alice, "high")) with { Account = Alice };
        var numberCondition = new FactCondition("incident.accountCount", FactKind.Number, FactScope.Incident, [], op, []);
        var levelCondition = new FactCondition("user.riskLevel", FactKind.Level, FactScope.User, PlaybookFacts.RiskLevels, op, []);

        Assert.Equal(Verdict.Unknown, numberCondition.Evaluate(context, false).Verdict);
        Assert.Equal(Verdict.Unknown, levelCondition.Evaluate(context, false).Verdict);
    }

    [Theory]
    [InlineData(ConditionOperator.AtLeast)]
    [InlineData(ConditionOperator.AtMost)]
    public void Programmatic_order_condition_with_multiple_values_fails_closed(ConditionOperator op)
    {
        var context = Context((Alice, "high")) with { Account = Alice };
        var numberCondition = new FactCondition("incident.accountCount", FactKind.Number, FactScope.Incident, [], op, ["1", "2"]);
        var levelCondition = new FactCondition("user.riskLevel", FactKind.Level, FactScope.User, PlaybookFacts.RiskLevels, op, ["low", "high"]);

        Assert.Equal(Verdict.Unknown, numberCondition.Evaluate(context, false).Verdict);
        Assert.Equal(Verdict.Unknown, levelCondition.Evaluate(context, false).Verdict);
    }

    [Fact]
    public void Numeric_comparison_preserves_precision_for_large_integers_and_handles_special_values()
    {
        static FactContext With(string value) => new(new IncidentContext
        {
            IncidentArmId = Kit.IncidentArmId,
            Enrichment = new IncidentEnrichment { Lookups = [new LookupResult("id", 1, new Dictionary<string, string> { ["Val"] = value }, [])] },
        }, new SoarOptions());

        // 2^53 and 2^53 + 1 collapse to the same double, so decimal precision is required.
        var isExact = new FactCondition("lookup.id.Val", FactKind.Text, FactScope.Incident, [], ConditionOperator.Is, ["9007199254740993"]);
        var atLeast = new FactCondition("lookup.id.Val", FactKind.Text, FactScope.Incident, [], ConditionOperator.AtLeast, ["9007199254740993"]);
        Assert.Equal(Verdict.No, isExact.Evaluate(With("9007199254740992"), false).Verdict);
        Assert.Equal(Verdict.Yes, isExact.Evaluate(With("9007199254740993"), false).Verdict);
        Assert.Equal(Verdict.No, atLeast.Evaluate(With("9007199254740992"), false).Verdict);

        // Equivalent numeric forms match, non-finite strings fail closed.
        var isTen = new FactCondition("lookup.id.Val", FactKind.Text, FactScope.Incident, [], ConditionOperator.Is, ["10.0"]);
        Assert.Equal(Verdict.Yes, isTen.Evaluate(With("10"), false).Verdict);
        Assert.Equal(Verdict.Unknown, atLeast.Evaluate(With("NaN"), false).Verdict);
        Assert.Equal(Verdict.Unknown, atLeast.Evaluate(With("Infinity"), false).Verdict);
        Assert.Equal(Verdict.Unknown, atLeast.Evaluate(With("-Infinity"), false).Verdict);
    }

    [Fact]
    public void Programmatic_nulls_unknown_operator_and_not_quantifier_behave_safely()
    {
        var context = Context((Alice, "low"), (Bob, "high"));
        var nullValue = new FactCondition("user.department", FactKind.Text, FactScope.User, [], ConditionOperator.Contains, [null!]);
        Assert.Equal(Verdict.No, nullValue.Evaluate(context with { Account = Alice }, false).Verdict);

        var badOp = new FactCondition("incident.severity", FactKind.Level, FactScope.Incident, PlaybookFacts.Severities, (ConditionOperator)999, ["Medium"]);
        Assert.Equal(Verdict.Unknown, badOp.Evaluate(context, false).Verdict);

        // Double negation restores the quantifier: any user high (every:false) -> Yes, every user high (every:true) -> No.
        const string doubleNot = """{ "not": { "not": { "fact": "user.riskLevel", "is": "high" } } }""";
        Assert.Equal(Verdict.Yes, Eval(doubleNot, context, every: false));
        Assert.Equal(Verdict.No, Eval(doubleNot, context, every: true));

        Assert.Throws<ArgumentNullException>(() => new AllOfCondition([]).Evaluate(null!, false));
        Assert.Throws<ArgumentNullException>(() => new AnyOfCondition([]).Evaluate(null!, false));
        Assert.Throws<ArgumentNullException>(() => new NotCondition(badOp).Evaluate(null!, false));

        var unknownLevelTarget = new FactCondition("user.riskLevel", FactKind.Level, FactScope.User, PlaybookFacts.RiskLevels, ConditionOperator.AtLeast, ["bogus"]);
        Assert.Equal(Verdict.Unknown, unknownLevelTarget.Evaluate(context with { Account = Alice }, false).Verdict);

        var nullSame = new FactCondition("user.department", FactKind.Text, FactScope.User, [], ConditionOperator.Is, [null!]);
        Assert.Equal(Verdict.No, nullSame.Evaluate(context with { Account = Alice }, false).Verdict);
    }
}
