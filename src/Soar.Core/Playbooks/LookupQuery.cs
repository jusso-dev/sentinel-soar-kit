using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Soar.Core.Model;
using Soar.Core.Queries;

namespace Soar.Core.Playbooks;

/// <summary>
/// Turns a playbook's KQL into the query that runs. Values from the incident are bound with <see cref="Kql.Let"/>
/// (base64 literals), so an attacker-controlled title or address can't change the query. Queries can only read this
/// tenant's own tables: anything that reaches outside is refused.
/// </summary>
public static partial class LookupQuery
{
    public const int MaxLength = 8000;

    /// <summary>
    /// The highest count a condition on a lookup's rows may use, and how many values of each kind a query gets. One more row
    /// than this is read, so "at most 1000" is false when there are more. The reader refuses to compare with a higher number,
    /// which could never be told apart.
    /// </summary>
    public const int MaxRows = 1000;

    /// <summary>Names a query can use, each a list of values from the incident.</summary>
    public static IReadOnlyList<(string Name, string Description, Func<IncidentContext, IEnumerable<string?>> Read)> Variables { get; } =
    [
        ("accounts", "Sign-in names of the accounts, lower case.", i => i.Accounts.Select(a => a.Upn).Concat(i.Enrichment?.Users.Select(u => u.UserPrincipalName) ?? []).Select(u => u?.ToLowerInvariant())),
        ("accountIds", "Entra object IDs of the accounts.", i => i.Accounts.Select(a => a.ObjectId)),
        ("devices", "Defender machine IDs.", i => i.Hosts.Select(h => h.MachineId)),
        ("deviceNames", "Device names, lower case.", i => i.Hosts.Select(h => h.HostName?.ToLowerInvariant())),
        ("ips", "IP addresses.", i => Values(i, "ip")),
        ("domains", "Domains, lower case.", i => Values(i, "domain").Select(v => v.ToLowerInvariant())),
        ("urls", "URLs.", i => Values(i, "url")),
        ("files", "File hashes, lower case.", i => Values(i, "file").Select(v => v.ToLowerInvariant())),
        ("senders", "Email sender addresses, lower case.", i => i.MailMessages.Select(m => m.Sender?.ToLowerInvariant())),
        ("messageIds", "Network message IDs of the emails, lower case.", i => i.MailMessages.Select(m => m.NetworkMessageId.ToLowerInvariant())),
    ];

    private static IEnumerable<string> Values(IncidentContext incident, string type) =>
        incident.Indicators.Where(i => PlaybookFacts.IndicatorTypeName(i.Type) == type).Select(i => i.Value);

    [GeneratedRegex(@"\b(externaldata|external_data|external_table|stored_query_result|http_request|http_request_post|cluster|workspace|resource|database|app|adx|arg)\s*\(|\b(externaldata|external_data|macro-expand)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Outside();

    [GeneratedRegex(@"\bevaluate\b(?:\s+hint\.[\w.]+\s*=\s*(?:""[^""]*""|[^\s(,)]+))*\s*(\w+)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Evaluate();

    /// <summary>KQL also lets a function be called by a quoted name: <c>['workspace']('x')</c>.</summary>
    [GeneratedRegex(@"\]\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex QuotedCall();

    [GeneratedRegex(@"\blet\s+(\w+)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LetName();

    [GeneratedRegex(@"^let\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LeadingLet();

    [GeneratedRegex(@"^(set|alias|declare|restrict)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LeadingControlStatement();

    private static readonly string[] AllowedPlugins = ["bag_unpack", "pivot", "narrow", "autocluster", "basket", "diffpatterns"];

    /// <summary>Problems with the query text, in plain words. Syntax is checked separately in CI, with Microsoft's KQL parser.</summary>
    public static IEnumerable<string> Check(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            yield break;
        }

        if (query.Length > MaxLength)
        {
            yield return $"The query is {query.Length} characters. The most is {MaxLength}.";
        }

        // To the KQL parser some of these are a space, or the end of a line and of the comment on it. Nobody would see it, and
        // neither would the checks below.
        foreach (var odd in query.EnumerateRunes().Where(IsInvisible).Take(1))
        {
            yield return $"The query has an invisible character in it (U+{odd.Value:X4}). Delete it, or type the line again.";
        }

        var cleaned = StripCommentsAndStrings(query);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            yield return "The query has nothing to run.";
            yield break;
        }

        if (cleaned.TrimEnd().EndsWith(';'))
        {
            yield return "Remove the semicolon at the end of the query.";
        }

        var statements = SplitTopLevelStatements(cleaned).Where(s => s.Length > 0).ToList();
        if (statements.Any(s => s.StartsWith('.')))
        {
            yield return "The query can't be a management command (starting with a dot).";
        }

        if (statements.Count > 1 && statements.Take(statements.Count - 1).Any(s => !LeadingLet().IsMatch(s)))
        {
            yield return "Only let statements can come before a semicolon; the lookup must be a single query.";
        }

        if (statements.Any(s => LeadingControlStatement().IsMatch(s)))
        {
            yield return "The query can't use set, alias, declare, or restrict statements.";
        }

        if (Outside().Match(cleaned) is { Success: true } outside)
        {
            yield return $"The query can't use {outside.Value.TrimEnd('(').Trim()}: lookups only read this tenant's own Defender and Sentinel tables.";
        }

        if (QuotedCall().IsMatch(cleaned))
        {
            yield return "The query can't call a function by a name in [brackets]. Write the name by itself.";
        }

        foreach (Match match in Evaluate().Matches(cleaned))
        {
            var plugin = match.Groups[1].Value;
            if (string.IsNullOrEmpty(plugin))
            {
                yield return $"The query can't use evaluate without one of the allowed plugins. Allowed: {string.Join(", ", AllowedPlugins)}.";
            }
            else if (!AllowedPlugins.Contains(plugin, StringComparer.OrdinalIgnoreCase))
            {
                yield return $"The query can't use the {plugin} plugin. Allowed: {string.Join(", ", AllowedPlugins)}.";
            }
        }

        foreach (var name in LetName().Matches(cleaned).Select(m => m.Groups[1].Value).Where(n => Variables.Any(v => v.Name == n)))
        {
            yield return $"\"{name}\" is filled in from the incident, so the query can't define it with let.";
        }
    }

    private static bool IsInvisible(Rune c) =>
        c.Value is not ('\t' or '\r' or '\n')
        && Rune.GetUnicodeCategory(c) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator;

    /// <summary>
    /// Removes KQL <c>//</c> line comments (preserving newlines) and masks closed string literals as <c>""</c> so
    /// comments can't hide operators or management commands and string contents don't trigger false positives.
    /// Unclosed string literals are left unmasked so nothing can hide behind a dangling quote.
    /// </summary>
    internal static string StripCommentsAndStrings(string query)
    {
        var sb = new StringBuilder(query.Length);
        var i = 0;
        while (i < query.Length)
        {
            if (i + 2 < query.Length && ((query[i] == '`' && query[i + 1] == '`' && query[i + 2] == '`')
                || (query[i] == '~' && query[i + 1] == '~' && query[i + 2] == '~')))
            {
                var offset = query.AsSpan(i + 3).IndexOf(query.AsSpan(i, 3), StringComparison.Ordinal);
                if (offset >= 0)
                {
                    sb.Append("\"\"");
                    i += offset + 6;
                    continue;
                }
            }

            if (query[i] == '@' && i + 1 < query.Length && query[i + 1] is '"' or '\'')
            {
                var quote = query[i + 1];
                var j = i + 2;
                while (j < query.Length && query[j] != '\r' && query[j] != '\n')
                {
                    if (query[j] == quote)
                    {
                        if (j + 1 < query.Length && query[j + 1] == quote)
                        {
                            j += 2;
                            continue;
                        }

                        break;
                    }

                    j++;
                }

                if (j < query.Length && query[j] == quote)
                {
                    sb.Append("\"\"");
                    i = j + 1;
                    continue;
                }
            }

            if (query[i] is '"' or '\'')
            {
                var quote = query[i];
                var j = i + 1;
                while (j < query.Length && query[j] != '\r' && query[j] != '\n')
                {
                    if (query[j] == '\\' && j + 1 < query.Length && query[j + 1] != '\r' && query[j + 1] != '\n')
                    {
                        j += 2;
                        continue;
                    }

                    if (query[j] == quote)
                    {
                        break;
                    }

                    j++;
                }

                if (j < query.Length && query[j] == quote)
                {
                    sb.Append("\"\"");
                    i = j + 1;
                    continue;
                }
            }

            if (query[i] == '/' && i + 1 < query.Length && query[i + 1] == '/')
            {
                i += 2;
                while (i < query.Length && query[i] != '\r' && query[i] != '\n')
                {
                    i++;
                }

                continue;
            }

            sb.Append(query[i]);
            i++;
        }

        return sb.ToString();
    }

    private static List<string> SplitTopLevelStatements(string cleaned)
    {
        var statements = new List<string>();
        int paren = 0, brace = 0, bracket = 0, start = 0;
        for (var i = 0; i < cleaned.Length; i++)
        {
            switch (cleaned[i])
            {
                case '(': paren++; break;
                case ')': if (paren > 0) paren--; break;
                case '{': brace++; break;
                case '}': if (brace > 0) brace--; break;
                case '[': bracket++; break;
                case ']': if (bracket > 0) bracket--; break;
                case ';' when paren == 0 && brace == 0 && bracket == 0:
                    statements.Add(cleaned[start..i].Trim());
                    start = i + 1;
                    break;
            }
        }

        statements.Add(cleaned[start..].Trim());
        return statements;
    }

    public static IReadOnlyList<string> VariablesIn(string query)
    {
        ArgumentNullException.ThrowIfNull(query);
        return [.. Variables.Select(v => v.Name).Where(n => Regex.IsMatch(query, $@"\b{n}\b", RegexOptions.CultureInvariant))];
    }

    /// <summary>Goes on its own line after the author's text.</summary>
    public static string RowCap { get; } = $"| take {(MaxRows + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)}";

    /// <summary>The query to run: a let for each variable it mentions, the author's text, and a row cap.</summary>
    public static string Build(string query, IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(incident);
        var used = VariablesIn(query);
        var lets = Variables.Where(v => used.Contains(v.Name))
            .Select(v => Kql.Let(v.Name, v.Read(incident).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxRows).ToArray()));
        // On its own line, so a trailing comment in the author's text can't swallow the cap.
        return $"{string.Join('\n', lets)}\n{query}\n{RowCap}";
    }
}
