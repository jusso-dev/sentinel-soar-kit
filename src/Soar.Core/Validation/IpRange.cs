using System.Net;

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
        if (IPNetwork.TryParse(value, out var network))
        {
            range = new IpRange(network);
            return true;
        }

        if (IPAddress.TryParse(value, out var ip))
        {
            var prefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            range = new IpRange(new IPNetwork(ip, prefix));
            return true;
        }

        return false;
    }

    public bool Contains(IPAddress address) => _network.Contains(address);
}
