using System.Net;
using System.Net.Sockets;

namespace Soar.Core.Validation;

/// <summary>An IP address or CIDR range, used by the allowlist.</summary>
public sealed class IpRange
{
    private readonly IPNetwork _network;

    private IpRange(IPNetwork network) => _network = network;

    public static bool TryParse(string? value, out IpRange? range)
    {
        range = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        value = value.Trim();
        var slash = value.IndexOf('/', StringComparison.Ordinal);
        if (slash >= 0)
        {
            var host = value[..slash];
            var prefixText = value[(slash + 1)..];
            if (!EntityValidator.IsIpAddress(host)
                || prefixText.Length == 0
                || !prefixText.All(char.IsAsciiDigit)
                || !IPNetwork.TryParse(value, out var network))
            {
                return false;
            }

            if (network.BaseAddress.IsIPv4MappedToIPv6 && network.PrefixLength >= 96)
            {
                network = new IPNetwork(network.BaseAddress.MapToIPv4(), network.PrefixLength - 96);
            }

            range = new IpRange(network);
            return true;
        }

        if (EntityValidator.IsIpAddress(value) && IPAddress.TryParse(value, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            var prefix = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            range = new IpRange(new IPNetwork(ip, prefix));
            return true;
        }

        return false;
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6 && _network.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            address = address.MapToIPv4();
        }

        return _network.Contains(address);
    }
}
