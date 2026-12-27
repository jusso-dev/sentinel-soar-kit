using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Soar.Core.Model;

namespace Soar.Core.Validation;

/// <summary>
/// Strict format checks for values taken from incident payloads (DESIGN.md 9.6).
/// Anything that fails is dropped before it reaches an API call or a query.
/// </summary>
public static partial class EntityValidator
{
    private const int MaxLength = 2048;

    public static bool IsGuid(string? value) =>
        value is { Length: 36 } && Guid.TryParseExact(value, "D", out _);

    /// <summary>A UPN or email address: one <c>@</c>, a sane local part, and a valid domain.</summary>
    public static bool IsUpn(string? value)
    {
        if (value is null || value.Length > 256)
        {
            return false;
        }

        var at = value.IndexOf('@', StringComparison.Ordinal);
        if (at <= 0 || at != value.LastIndexOf('@') || at == value.Length - 1)
        {
            return false;
        }

        return UpnLocalPart().IsMatch(value[..at]) && IsDomain(value[(at + 1)..]);
    }

    public static bool IsEmailAddress(string? value) => IsUpn(value);

    /// <summary>Defender for Endpoint machine IDs are 40 hex characters.</summary>
    public static bool IsMachineId(string? value) => value is { Length: 40 } && IsHex(value);

    public static bool IsIpAddress(string? value)
    {
        if (value is not { Length: > 0 and <= 45 }
            || value.Contains('%', StringComparison.Ordinal)
            || value.Any(char.IsWhiteSpace))
        {
            return false;
        }

        if (!value.Contains(':', StringComparison.Ordinal))
        {
            return IsStrictIpv4(value.AsSpan());
        }

        // Mixed IPv4-in-IPv6 literals (e.g. ::ffff:10.0.0.1) must also have a strict decimal dotted-quad.
        var lastColon = value.LastIndexOf(':');
        if (value.Contains('.', StringComparison.Ordinal) && !IsStrictIpv4(value.AsSpan(lastColon + 1)))
        {
            return false;
        }

        return IPAddress.TryParse(value, out var ip)
            && ip.AddressFamily == AddressFamily.InterNetworkV6
            && ip.ScopeId == 0;
    }

    /// <summary>Strict decimal dotted-quad IPv4: rejects shorthand (10.1), octal (010.0.0.1) and hex (0x0a.0.0.1).</summary>
    internal static bool IsStrictIpv4(ReadOnlySpan<char> value)
    {
        var octets = 0;
        var pos = 0;
        while (pos < value.Length)
        {
            var dot = value[pos..].IndexOf('.');
            var part = dot < 0 ? value[pos..] : value.Slice(pos, dot);
            if (part.Length is 0 or > 3 || (part.Length > 1 && part[0] == '0'))
            {
                return false;
            }

            var number = 0;
            foreach (var c in part)
            {
                if (!char.IsAsciiDigit(c))
                {
                    return false;
                }

                number = (number * 10) + (c - '0');
            }

            if (number > 255)
            {
                return false;
            }

            octets++;
            if (dot < 0)
            {
                break;
            }

            pos += dot + 1;
            if (pos == value.Length)
            {
                return false;
            }
        }

        return octets == 4;
    }

    public static bool IsDomain(string? value) =>
        value is { Length: > 0 and <= 253 } && Domain().IsMatch(value);

    public static bool IsUrl(string? value) =>
        value is { Length: > 0 and <= MaxLength }
        && !value.Any(char.IsControl)
        && Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
        && !string.IsNullOrEmpty(uri.Host);

    public static bool IsSha1(string? value) => value is { Length: 40 } && IsHex(value);
    public static bool IsSha256(string? value) => value is { Length: 64 } && IsHex(value);
    public static bool IsMd5(string? value) => value is { Length: 32 } && IsHex(value);

    /// <summary>Defender network message IDs are GUIDs.</summary>
    public static bool IsNetworkMessageId(string? value) => IsGuid(value);

    public static bool IsValidIndicator(IndicatorType type, string? value) => type switch
    {
        IndicatorType.IpAddress => IsIpAddress(value),
        IndicatorType.DomainName => IsDomain(value),
        IndicatorType.Url => IsUrl(value),
        IndicatorType.FileSha1 => IsSha1(value),
        IndicatorType.FileSha256 => IsSha256(value),
        IndicatorType.FileMd5 => IsMd5(value),
        _ => false,
    };

    /// <summary>A user target: an Entra object ID or a UPN.</summary>
    public static bool IsUserTarget(string? value) => IsGuid(value) || IsUpn(value);

    private static bool IsHex(string value)
    {
        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex(@"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex UpnLocalPart();

    [GeneratedRegex(@"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$", RegexOptions.CultureInvariant)]
    private static partial Regex Domain();
}
