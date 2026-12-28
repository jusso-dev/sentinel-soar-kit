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

        if (type is IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5 && SharedServices.IsEmptyFile(value))
        {
            return GuardResult.Deny(GuardCodes.Allowlisted, "This is the hash of an empty file, which says nothing about what was in it.");
        }

        var allow = options.CurrentValue.Allowlist;
        var listed = type switch
        {
            IndicatorType.IpAddress => IsAllowedIp(IPAddress.Parse(value), allow.IpRanges),
            IndicatorType.DomainName => IsAllowedDomain(value, allow.Domains),
            IndicatorType.Url => IsAllowedHost(new Uri(value).IdnHost, allow),
            IndicatorType.FileSha1 or IndicatorType.FileSha256 or IndicatorType.FileMd5 =>
                (allow.FileHashes ?? []).Any(h => !string.IsNullOrWhiteSpace(h) && string.Equals(h.Trim(), value, StringComparison.OrdinalIgnoreCase)),
            _ => false,
        };

        if (listed)
        {
            return GuardResult.Deny(GuardCodes.Allowlisted, "Indicator is on the client allowlist.");
        }

        return type switch { IndicatorType.DomainName => SharedServices.Covers(value), IndicatorType.Url => SharedServices.Covers(new Uri(value)), _ => false }
            ? GuardResult.Deny(GuardCodes.SharedService, "Everybody needs this address: blocking it would stop sign-in or a shared service for the whole organisation.")
            : GuardResult.Allow();
    }

    private static bool IsAllowedHost(string host, AllowlistOptions allow) =>
        IPAddress.TryParse(host.Trim('[', ']'), out var ip)
            ? IsAllowedIp(ip, allow.IpRanges)
            : IsAllowedDomain(host, allow.Domains);

    internal static bool IsAllowedDomain(string domain, IEnumerable<string>? allowed)
    {
        if (string.IsNullOrWhiteSpace(domain) || allowed is null)
        {
            return false;
        }

        var d = domain.Trim().Trim('.');
        if (d.Length == 0)
        {
            return false;
        }

        return allowed.Any(a =>
        {
            if (string.IsNullOrWhiteSpace(a))
            {
                return false;
            }

            var entry = a.Trim().Trim('.');
            return entry.Length > 0
                && (d.Equals(entry, StringComparison.OrdinalIgnoreCase)
                    || d.EndsWith("." + entry, StringComparison.OrdinalIgnoreCase));
        });
    }

    private static bool IsAllowedIp(IPAddress ip, IEnumerable<string>? ranges) =>
        ranges is not null && ranges.Any(r => IpRange.TryParse(r, out var range) && range!.Contains(ip));
}
