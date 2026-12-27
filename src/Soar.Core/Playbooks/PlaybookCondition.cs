using System.Globalization;

namespace Soar.Core.Playbooks;

public enum ConditionOperator
{
    Is,
    IsNot,
    Contains,
    DoesNotContain,
    AtLeast,
    AtMost,
}

/// <summary>Yes, no, or can't tell because a fact isn't known.</summary>
public enum Verdict
{
    No,
    Unknown,
    Yes,
}

/// <summary>A verdict and, when it's Unknown, the facts that weren't known.</summary>
public sealed record ConditionResult(Verdict Verdict, IReadOnlyList<string> Missing)
{
    public static ConditionResult Of(bool value) => new(value ? Verdict.Yes : Verdict.No, []);
    public static ConditionResult Unknown(string fact) => new(Verdict.Unknown, [fact]);
}

/// <summary>
/// A step's <c>when</c>. Three-valued: an unknown fact makes a condition Unknown, never Yes, and "not unknown" is
/// still Unknown. So missing data can't trigger an action, however the condition is written.
/// </summary>
public abstract record PlaybookCondition
{
    /// <param name="context">What the step is acting on.</param>
    /// <param name="everyMustMatch">
    /// How to read a fact about something other than the step's target (for example a user fact on an incident
    /// step). False: true when any one of them matches. True: every one must match.
    /// </param>
    public abstract ConditionResult Evaluate(FactContext context, bool everyMustMatch);

    /// <summary>Every fact the condition reads.</summary>
    public abstract IEnumerable<string> Facts { get; }

    protected static ConditionResult And(IEnumerable<ConditionResult> results) => Combine(results, Verdict.No, Verdict.Yes);
    protected static ConditionResult Or(IEnumerable<ConditionResult> results) => Combine(results, Verdict.Yes, Verdict.No);

    // One decisive result settles it even when others are unknown; otherwise an unknown wins.
    private static ConditionResult Combine(IEnumerable<ConditionResult> results, Verdict decisive, Verdict otherwise)
    {
        var all = results.ToList();
        return all.Any(r => r.Verdict == decisive) ? new(decisive, [])
            : all.Any(r => r.Verdict == Verdict.Unknown) ? new(Verdict.Unknown, [.. all.SelectMany(r => r.Missing).Distinct(StringComparer.Ordinal)])
            : new(otherwise, []);
    }
}

public sealed record AllOfCondition(IReadOnlyList<PlaybookCondition> Conditions) : PlaybookCondition
{
    public override IEnumerable<string> Facts => Conditions.SelectMany(c => c.Facts);

    public override ConditionResult Evaluate(FactContext context, bool everyMustMatch)
    {
        ArgumentNullException.ThrowIfNull(context);
        return And(Conditions.Select(c => c.Evaluate(context, everyMustMatch)));
    }
}

public sealed record AnyOfCondition(IReadOnlyList<PlaybookCondition> Conditions) : PlaybookCondition
{
    public override IEnumerable<string> Facts => Conditions.SelectMany(c => c.Facts);

    public override ConditionResult Evaluate(FactContext context, bool everyMustMatch)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Or(Conditions.Select(c => c.Evaluate(context, everyMustMatch)));
    }
}

public sealed record NotCondition(PlaybookCondition Condition) : PlaybookCondition
{
    public override IEnumerable<string> Facts => Condition.Facts;

    // "Every user is not high risk" means "it isn't true that any user is high risk", so the reading flips inside
    // a not. Without this, closing an incident "when not high risk" would pass if just one user was low risk.
    public override ConditionResult Evaluate(FactContext context, bool everyMustMatch)
    {
        ArgumentNullException.ThrowIfNull(context);
        var inner = Condition.Evaluate(context, !everyMustMatch);
        return inner.Verdict switch
        {
            Verdict.Yes => new(Verdict.No, []),
            Verdict.No => new(Verdict.Yes, []),
            _ => inner,
        };
    }
}

public sealed record FactCondition(string Fact, FactKind Kind, FactScope Scope, IReadOnlyList<string> Levels, ConditionOperator Operator, IReadOnlyList<string> Values)
    : PlaybookCondition
{
    public override IEnumerable<string> Facts => [Fact];

    public override ConditionResult Evaluate(FactContext context, bool everyMustMatch)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Has(Scope) || context.Given?.ContainsKey(Fact) == true)
        {
            return EvaluateOne(context);
        }

        // With no user on the incident, nothing can be said about "the user", either way.
        var results = context.Each(Scope).Select(EvaluateOne).ToList();
        return results.Count == 0 ? ConditionResult.Unknown(Fact) : everyMustMatch ? And(results) : Or(results);
    }

    private ConditionResult EvaluateOne(FactContext context)
    {
        var value = PlaybookFacts.Read(Fact, context);
        return value.Known && Compare(value.Items) is { } result ? ConditionResult.Of(result) : ConditionResult.Unknown(Fact);
    }

    /// <summary>Null when the value can't be compared (a number that isn't one, a level not on the scale, or no values to compare against).</summary>
    private bool? Compare(IReadOnlyList<string> items) => Values is not { Count: > 0 } ? null : Operator switch
    {
        ConditionOperator.Is => items.Any(i => Values.Any(v => Same(i, v))),
        ConditionOperator.IsNot => !items.Any(i => Values.Any(v => Same(i, v))),
        ConditionOperator.Contains => Contains(items),
        ConditionOperator.DoesNotContain => !Contains(items),
        ConditionOperator.AtLeast => Order(items) is { } d ? d >= 0 : null,
        ConditionOperator.AtMost => Order(items) is { } d ? d <= 0 : null,
        _ => null,
    };

    private bool Contains(IReadOnlyList<string> items) => Kind == FactKind.List
        ? items.Any(i => i is not null && Values.Any(v => v is not null && string.Equals(i, v, StringComparison.OrdinalIgnoreCase)))
        : items.Any(i => i is not null && Values.Any(v => v is not null && i.Contains(v, StringComparison.OrdinalIgnoreCase)));

    private static bool Same(string item, string value)
    {
        if (item is null || value is null)
        {
            return false;
        }

        if (TryDecimal(item, out var da) && TryDecimal(value, out var db))
        {
            return da == db;
        }

        return TryNumber(item, out var a) && TryNumber(value, out var b)
            ? a == b
            : string.Equals(item, value, StringComparison.OrdinalIgnoreCase);
    }

    private int? Order(IReadOnlyList<string> items)
    {
        if (items.Count != 1 || Values.Count != 1)
        {
            return null;
        }

        if (Levels.Count > 0)
        {
            var (at, wanted) = (LevelIndex(items[0]), LevelIndex(Values[0]));
            return at < 0 || wanted < 0 ? null : at.CompareTo(wanted);
        }

        if (TryDecimal(items[0], out var da) && TryDecimal(Values[0], out var db))
        {
            return da.CompareTo(db);
        }

        return TryNumber(items[0], out var a) && TryNumber(Values[0], out var b) ? a.CompareTo(b) : null;
    }

    private int LevelIndex(string value)
    {
        for (var i = 0; i < Levels.Count; i++)
        {
            if (string.Equals(Levels[i], value, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static bool TryDecimal(string value, out decimal number) =>
        decimal.TryParse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out number);

    internal static bool TryNumber(string value, out double number) =>
        double.TryParse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out number)
        && double.IsFinite(number);
}
