using System.Net;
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
    /// <summary>
    /// A name somebody else chose, such as an inbox rule's or an app's, cut short enough that what follows it still gets read. An
    /// attacker who names a forwarding rule with a paragraph would otherwise push "forwards to" off the card.
    /// </summary>
    public static string Name(string? value) => Safe(value, MaxName);

    public const int MaxName = 80;

    public static string Safe(string? value, int max = 300)
    {
        if (string.IsNullOrEmpty(value) || max <= 0)
        {
            return "";
        }

        var sb = new StringBuilder(Math.Min(value.Length, max) + 16);
        foreach (var c in value)
        {
            if (IsBidiControl(c))
            {
                continue;
            }

            if (sb.Length >= max)
            {
                if (sb.Length > 0 && char.IsHighSurrogate(sb[^1]))
                {
                    sb.Length--;
                }

                sb.Append('…');
                break;
            }

            if (char.IsControl(c) || c is '\u2028' or '\u2029')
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

    /// <summary>For the incident comment and emails. Text can't turn itself around there either, and read as another name.</summary>
    public static string Html(string? value) => WebUtility.HtmlEncode(string.Concat((value ?? "").Where(c => !IsBidiControl(c))));

    /// <summary>A link is only emitted when it's https on a Microsoft portal host, with no userinfo or custom port.</summary>
    public static bool IsSafeLink(string? url) =>
        url is { Length: > 0 and <= 2048 }
        && !char.IsWhiteSpace(url[0])
        && !char.IsWhiteSpace(url[^1])
        && !url.Any(c => char.IsControl(c) || c is '\u2028' or '\u2029' || IsBidiControl(c))
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && string.IsNullOrEmpty(uri.UserInfo)
        && uri.IsDefaultPort
        && AllowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase);

    internal static bool IsBidiControl(char c) =>
        c is '\u061C' or '\u200E' or '\u200F' or (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069');

    public static IReadOnlyList<string> AllowedHosts { get; } =
        ["portal.azure.com", "security.microsoft.com", "defender.microsoft.com", "entra.microsoft.com", "admin.microsoft.com"];
}
