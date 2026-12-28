using System.Globalization;
using System.Text;

namespace Soar.Core.Validation;

/// <summary>
/// Characters nobody sees. Names copied from Teams or Word often bring one along, and a name with one in it matches nothing.
/// </summary>
public static class InvisibleText
{
    /// <summary>The first control or formatting character, as <c>U+200B</c>, or null. Tabs and line breaks are fine.</summary>
    public static string? Find(string text) => Find(text, _ => false);

    /// <summary>As <see cref="Find(string)"/>, and also a space that isn't an ordinary one. For names that have to match.</summary>
    public static string? FindInName(string text) => Find(text, c => c.Value != ' ' && Rune.GetUnicodeCategory(c) == UnicodeCategory.SpaceSeparator);

    private static string? Find(string text, Func<Rune, bool> also)
    {
        ArgumentNullException.ThrowIfNull(text);
        foreach (var c in text.EnumerateRunes())
        {
            if (c.Value is not ('\t' or '\r' or '\n') && (also(c) || Rune.GetUnicodeCategory(c) is UnicodeCategory.Control
                or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator))
            {
                return $"U+{c.Value:X4}";
            }
        }

        return null;
    }
}
