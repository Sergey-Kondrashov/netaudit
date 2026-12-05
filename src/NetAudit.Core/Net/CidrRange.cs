using System.Net;
using System.Net.Sockets;

namespace NetAudit.Core.Net;

/// <summary>An IPv4 network in CIDR notation, e.g. 192.168.1.0/24.</summary>
public sealed class CidrRange
{
    // Ranges we treat as "ours": RFC 1918, loopback and link-local.
    private static readonly (uint Network, int Prefix)[] PrivateBlocks =
    {
        (ToUInt(IPAddress.Parse("10.0.0.0")), 8),
        (ToUInt(IPAddress.Parse("172.16.0.0")), 12),
        (ToUInt(IPAddress.Parse("192.168.0.0")), 16),
        (ToUInt(IPAddress.Parse("127.0.0.0")), 8),
        (ToUInt(IPAddress.Parse("169.254.0.0")), 16),
    };

    private readonly uint _network;

    public int PrefixLength { get; }

    private CidrRange(uint network, int prefixLength)
    {
        _network = network;
        PrefixLength = prefixLength;
    }

    public IPAddress NetworkAddress => ToAddress(_network);

    private uint Mask => PrefixLength == 0 ? 0 : uint.MaxValue << (32 - PrefixLength);
    private uint Last => _network | ~Mask;

    /// <summary>Number of addresses we would actually probe (see <see cref="Hosts"/>).</summary>
    public long HostCount => PrefixLength >= 31
        ? 1L << (32 - PrefixLength)
        : (1L << (32 - PrefixLength)) - 2;

    /// <summary>True if the whole range lies inside private address space.</summary>
    public bool IsPrivate => PrivateBlocks.Any(b =>
        PrefixLength >= b.Prefix && InBlock(_network, b.Network, b.Prefix));

    public static bool TryParse(string? text, out CidrRange? range)
    {
        range = null;
        if (string.IsNullOrWhiteSpace(text)) return false;

        var parts = text.Trim().Split('/');
        if (parts.Length > 2) return false;
        if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return false;
        // IPAddress.TryParse accepts "1" or "1.2" as shorthand; we want four dotted octets.
        if (parts[0].Count(c => c == '.') != 3) return false;

        var prefix = 32;
        if (parts.Length == 2 && (!int.TryParse(parts[1], out prefix) || prefix is < 0 or > 32))
            return false;

        var mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        range = new CidrRange(ToUInt(ip) & mask, prefix);
        return true;
    }

    /// <summary>
    /// Every address worth probing. For /30 and larger we skip the network and broadcast
    /// addresses; /31 and /32 have none to skip.
    /// </summary>
    public IEnumerable<IPAddress> Hosts()
    {
        var first = _network;
        var last = Last;
        if (PrefixLength <= 30)
        {
            first++;
            last--;
        }
        for (var current = first; ; current++)
        {
            yield return ToAddress(current);
            if (current == last) yield break; // compare before incrementing: avoids uint overflow at 255.255.255.255
        }
    }

    public override string ToString() => $"{NetworkAddress}/{PrefixLength}";

    private static bool InBlock(uint address, uint blockNetwork, int blockPrefix)
    {
        var mask = uint.MaxValue << (32 - blockPrefix);
        return (address & mask) == blockNetwork;
    }

    public static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    public static IPAddress ToAddress(uint value) =>
        new(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value });
}
