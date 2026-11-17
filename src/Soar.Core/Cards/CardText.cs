using System.Text;

namespace Soar.Core.Cards;

/// <summary>
/// Makes untrusted text (incident titles, UPNs, rule names, Graph values) safe for an Adaptive Card.
/// Untrusted text only ever goes into RichTextBlock TextRuns, which Adaptive Cards never render as
/// markdown. On top of that this strips control characters, breaks <c>{{</c> (card date/time functions and
/// templating), backslash-escapes markdown characters in case a host renders it anyway, and truncates.
/// </summary>
public static class CardText
{
    private const string MarkdownChars = "\\`*_{}[]()#+-.!|<>~";

    public static string Safe(string? value, int max = 300)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "";
        }

        var sb = new StringBuilder(Math.Min(value.Length, max) + 16);
        foreach (var c in value)
        {
            if (sb.Length >= max)
            {
                sb.Append('…');
                break;
            }

            if (char.IsControl(c))
            {
                sb.Append(' ');
            }
            else if (MarkdownChars.Contains(c, StringComparison.Ordinal))
            {
                sb.Append('\\').Append(c);
            }
            else
            {
                sb.Append(c);
            }
        }

        // "{{" starts a card function or template expression; "\{\{" is already escaped above, this is belt and braces.
        return sb.ToString().Replace("{{", "{ {", StringComparison.Ordinal);
    }

    /// <summary>A link is only emitted when it's https on a Microsoft portal host.</summary>
    public static bool IsSafeLink(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && AllowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<string> AllowedHosts { get; } =
        ["portal.azure.com", "security.microsoft.com", "defender.microsoft.com", "entra.microsoft.com", "admin.microsoft.com"];
}
