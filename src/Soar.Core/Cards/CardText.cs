using System.Text;

namespace Soar.Core.Cards;

/// <summary>
/// Makes untrusted text (incident titles, UPNs, rule names, Graph values) safe for an Adaptive Card.
/// Untrusted text only ever goes into RichTextBlock TextRuns, which Adaptive Cards never render as
/// markdown, so markdown characters are left as they are: escaping them showed literal backslashes in Teams
/// (dev tenant, 18-11-2026). This strips control characters, breaks <c>{{</c> (card date/time functions and
/// templating) and truncates.
/// </summary>
public static class CardText
{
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
            else
            {
                sb.Append(c);
            }
        }

        // "{{" starts a card date/time function or template expression. Repeat so 3+ braces can't leave a pair behind.
        var text = sb.ToString();
        while (text.Contains("{{", StringComparison.Ordinal))
        {
            text = text.Replace("{{", "{ {", StringComparison.Ordinal);
        }

        return text;
    }

    /// <summary>A link is only emitted when it's https on a Microsoft portal host, with no userinfo or custom port.</summary>
    public static bool IsSafeLink(string? url) =>
        url is not null
        && !url.Any(char.IsControl)
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && string.IsNullOrEmpty(uri.UserInfo)
        && uri.IsDefaultPort
        && AllowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<string> AllowedHosts { get; } =
        ["portal.azure.com", "security.microsoft.com", "defender.microsoft.com", "entra.microsoft.com", "admin.microsoft.com"];
}
