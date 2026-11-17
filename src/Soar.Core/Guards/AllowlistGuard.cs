using System.Net;
using Microsoft.Extensions.Options;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Guards;

/// <summary>Refuses to block an indicator on the client's allowlist (DESIGN.md 6.4).</summary>
public sealed class AllowlistGuard(IOptionsMonitor<SoarOptions> options)
{
    public GuardResult Check(IndicatorType type, string value)
    {
        if (!EntityValidator.IsValidIndicator(type, value))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, $"Value is not a valid {type}.");
        }

        var allow = options.CurrentValue.Allowlist;
        var listed = type switch
        {
            IndicatorType.IpAddress => IsAllowedIp(IPAddress.Parse(value), allow.IpRanges),
            IndicatorType.DomainName => IsAllowedDomain(value, allow.Domains),
            IndicatorType.Url => IsAllowedHost(new Uri(value).Host, allow),
            IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5 =>
                allow.FileHashes.Contains(value, StringComparer.OrdinalIgnoreCase),
            _ => false,
        };

        return listed
            ? GuardResult.Deny(GuardCodes.Allowlisted, "Indicator is on the client allowlist.")
            : GuardResult.Allow();
    }

    private static bool IsAllowedHost(string host, AllowlistOptions allow) =>
        IPAddress.TryParse(host.Trim('[', ']'), out var ip)
            ? IsAllowedIp(ip, allow.IpRanges)
            : IsAllowedDomain(host, allow.Domains);

    internal static bool IsAllowedDomain(string domain, IEnumerable<string> allowed)
    {
        var d = domain.TrimEnd('.');
        return allowed.Any(a =>
        {
            var entry = a.Trim().TrimEnd('.');
            return entry.Length > 0
                && (d.Equals(entry, StringComparison.OrdinalIgnoreCase)
                    || d.EndsWith("." + entry, StringComparison.OrdinalIgnoreCase));
        });
    }

    private static bool IsAllowedIp(IPAddress ip, IEnumerable<string> ranges) =>
        ranges.Any(r => IpRange.TryParse(r, out var range) && range!.Contains(ip));
}
