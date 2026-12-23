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
    public const int MaxRows = 50;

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

    [GeneratedRegex(@"\b(externaldata|external_table|http_request|http_request_post|cluster|workspace|database|app|adx|arg)\s*\(|\bexternaldata\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Outside();

    [GeneratedRegex(@"\bevaluate\s+(?:hint\.\S+\s+)*(\w+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Evaluate();

    [GeneratedRegex(@"\blet\s+(\w+)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LetName();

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

        if (query.TrimStart().StartsWith('.'))
        {
            yield return "The query can't be a management command (starting with a dot).";
        }

        if (query.TrimEnd().EndsWith(';'))
        {
            yield return "Remove the semicolon at the end of the query.";
        }

        if (Outside().Match(query) is { Success: true } outside)
        {
            yield return $"The query can't use {outside.Value.TrimEnd('(').Trim()}: lookups only read this tenant's own Defender and Sentinel tables.";
        }

        foreach (var plugin in Evaluate().Matches(query).Select(m => m.Groups[1].Value).Where(p => !AllowedPlugins.Contains(p, StringComparer.OrdinalIgnoreCase)))
        {
            yield return $"The query can't use the {plugin} plugin. Allowed: {string.Join(", ", AllowedPlugins)}.";
        }

        foreach (var name in LetName().Matches(query).Select(m => m.Groups[1].Value).Where(n => Variables.Any(v => v.Name == n)))
        {
            yield return $"\"{name}\" is filled in from the incident, so the query can't define it with let.";
        }
    }

    public static IReadOnlyList<string> VariablesIn(string query) =>
        [.. Variables.Select(v => v.Name).Where(n => Regex.IsMatch(query, $@"\b{n}\b", RegexOptions.CultureInvariant))];

    /// <summary>The query to run: a let for each variable it mentions, the author's text, and a row cap.</summary>
    public static string Build(string query, IncidentContext incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var used = VariablesIn(query);
        var lets = Variables.Where(v => used.Contains(v.Name))
            .Select(v => Kql.Let(v.Name, v.Read(incident).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(100).ToArray()));
        // On its own line, so a trailing comment in the author's text can't swallow the cap.
        return $"{string.Join('\n', lets)}\n{query}\n| take {MaxRows}";
    }
}
