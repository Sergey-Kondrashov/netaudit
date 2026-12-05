using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;

namespace NetAudit.Core.Discovery;

/// <summary>
/// The ARP cache maps IP addresses to MAC addresses for machines on our own subnet.
/// After we ping a host, its entry is in the cache, which is how we learn MACs without
/// needing raw sockets or admin rights.
/// </summary>
public static partial class ArpTable
{
    // One pattern covers all three OS formats: an IPv4 address followed later on the line by a MAC.
    //   Linux   /proc/net/arp:  192.168.1.1  0x1  0x2  aa:bb:cc:dd:ee:ff  *  eth0
    //   Windows arp -a:         192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic
    //   macOS   arp -an:        ? (192.168.1.1) at a:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
    [GeneratedRegex(@"(?<ip>\d{1,3}(?:\.\d{1,3}){3}).*?(?<mac>[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})")]
    private static partial Regex LinePattern();

    /// <summary>Parses ARP output into an IP-to-MAC map. Incomplete and multicast entries are dropped.</summary>
    public static Dictionary<string, string> Parse(string text)
    {
        var result = new Dictionary<string, string>();
        foreach (var line in text.Split('\n'))
        {
            var m = LinePattern().Match(line);
            if (!m.Success) continue;

            var ip = m.Groups["ip"].Value;
            var mac = MacAddress.Normalize(m.Groups["mac"].Value);
            if (mac is null || !IPAddress.TryParse(ip, out _)) continue;
            if (mac == "00:00:00:00:00:00" || MacAddress.IsGroupAddress(mac)) continue;

            result[ip] = mac;
        }
        return result;
    }

    /// <summary>Reads the ARP cache of the machine we run on. Returns an empty map if that fails.</summary>
    public static Dictionary<string, string> ReadSystem()
    {
        try
        {
            if (File.Exists("/proc/net/arp"))
                return Parse(File.ReadAllText("/proc/net/arp"));

            var psi = new ProcessStartInfo("arp", "-a")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(psi);
            if (process is null) return new();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit(3000);
            return Parse(output);
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return new();
        }
    }
}
