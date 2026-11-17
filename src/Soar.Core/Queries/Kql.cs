using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Soar.Core.Queries;

/// <summary>
/// Builds KQL with values passed safely (DESIGN.md 9.6). Values never appear in the query as text: each
/// value set is serialised to JSON, base64-encoded, and bound with
/// <c>let name = parse_json(base64_decode_tostring("..."));</c>. Base64 can't contain a quote or a pipe,
/// so no value can break out of its literal. Table and column names come from config and must pass
/// <see cref="IsIdentifier"/>.
/// </summary>
public static partial class Kql
{
    /// <summary>A <c>let</c> statement binding <paramref name="name"/> to <paramref name="value"/> (any JSON-serialisable value).</summary>
    public static string Let(string name, object value)
    {
        if (!IsIdentifier(name))
        {
            throw new ArgumentException($"'{name}' is not a valid KQL identifier.", nameof(name));
        }

        var json = JsonSerializer.Serialize(value);
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        return $"let {name} = parse_json(base64_decode_tostring(\"{b64}\"));";
    }

    /// <summary>A KQL <c>datetime(...)</c> literal. Formatted from a DateTimeOffset, never from input text.</summary>
    public static string DateTime(DateTimeOffset value) =>
        "datetime(" + value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture) + ")";

    /// <summary>A KQL timespan literal in whole minutes, for example <c>10080m</c>.</summary>
    public static string Minutes(TimeSpan value) =>
        ((long)Math.Max(1, value.TotalMinutes)).ToString(CultureInfo.InvariantCulture) + "m";

    /// <summary>Table or column name check: letters, digits and underscore, starting with a letter.</summary>
    public static bool IsIdentifier(string? value) => value is { Length: > 0 and <= 128 } && Identifier().IsMatch(value);

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_]*$", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();
}
