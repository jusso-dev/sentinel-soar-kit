using System.Text.RegularExpressions;

namespace Soar.Core.Playbooks;

/// <summary>
/// Fills <c>{{fact}}</c> placeholders in a playbook's messages. The result is untrusted text (it can hold an
/// incident title), so callers send it through the same encoding as any other incident value.
/// </summary>
public static partial class PlaybookText
{
    private const int MaxValues = 5;

    [GeneratedRegex(@"\{\{\s*([A-Za-z][A-Za-z0-9_.]*)\s*\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholder();

    public static IEnumerable<string> Placeholders(string text) => Placeholder().Matches(text ?? "").Select(m => m.Groups[1].Value);

    public static string Render(string text, FactContext context, int max)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(context);
        var result = Placeholder().Replace(text, m => Value(m.Groups[1].Value, context));
        if (result.Length <= max)
        {
            return result;
        }

        if (max <= 1)
        {
            return max == 1 ? "…" : "";
        }

        var cut = max - 1;
        if (cut > 0 && char.IsHighSurrogate(result[cut - 1]))
        {
            cut--;
        }

        return string.Concat(result.AsSpan(0, cut), "…");
    }

    /// <summary>A fact about something other than the step's target lists every one of them, for example all the user names.</summary>
    private static string Value(string name, FactContext context)
    {
        if (!PlaybookFacts.TryGet(name, out var fact) || context.Has(fact.Scope) || context.Given?.ContainsKey(name) == true)
        {
            return PlaybookFacts.Read(name, context).Display;
        }

        var values = context.Each(fact.Scope).Select(c => PlaybookFacts.Read(name, c)).Where(v => v.Known)
            .Select(v => v.Display).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return values.Count == 0 ? "unknown"
            : string.Join(", ", values.Take(MaxValues)) + (values.Count > MaxValues ? $" and {values.Count - MaxValues} more" : "");
    }
}
