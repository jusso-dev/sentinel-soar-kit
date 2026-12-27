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
            if (!IPNetwork.TryParse(value, out var network)
                || (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork && host.Count(c => c == '.') != 3))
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

        if (IPAddress.TryParse(value, out var ip)
            && (ip.AddressFamily != AddressFamily.InterNetwork || value.Count(c => c == '.') == 3))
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
