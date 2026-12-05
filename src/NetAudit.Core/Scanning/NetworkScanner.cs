using System.Net;
using NetAudit.Core.Discovery;
using NetAudit.Core.Model;
using NetAudit.Core.Net;

namespace NetAudit.Core.Scanning;

/// <summary>Runs the whole pipeline: discover live hosts, enrich them, scan their ports.</summary>
public sealed class NetworkScanner
{
    private readonly ScanOptions _options;
    private readonly OuiLookup _oui;

    public NetworkScanner(ScanOptions options, OuiLookup oui)
    {
        _options = options;
        _oui = oui;
    }

    public async Task<Inventory> RunAsync(CidrRange range, IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report($"Discovering live hosts in {range} ({range.HostCount} addresses)...");
        var discovery = new HostDiscovery(_options.ConnectTimeout, _options.MaxConcurrency);
        var alive = await discovery.FindAliveAsync(range.Hosts(), null, ct).ConfigureAwait(false);
        progress?.Report($"{alive.Count} host(s) answered.");

        // Pinging filled the ARP cache, so read it now, once, for all hosts.
        var arp = ArpTable.ReadSystem();
        var scanner = new PortScanner(_options);

        var hostTasks = alive.Select(async ip =>
        {
            var key = ip.ToString();
            var mac = arp.GetValueOrDefault(key);
            var ports = await scanner.ScanAsync(ip, ct).ConfigureAwait(false);
            progress?.Report($"  {key}: {ports.Count} open port(s)");
            return new Host
            {
                Ip = key,
                Mac = mac,
                Vendor = _oui.Lookup(mac),
                Hostname = await ResolveNameAsync(ip, ct).ConfigureAwait(false),
                OpenPorts = ports,
            };
        }).ToList();

        var hosts = await Task.WhenAll(hostTasks).ConfigureAwait(false);
        return new Inventory
        {
            ScannedAt = DateTimeOffset.UtcNow,
            Network = range.ToString(),
            Hosts = hosts.OrderBy(h => CidrRange.ToUInt(IPAddress.Parse(h.Ip))).ToList(),
        };
    }

    private static async Task<string?> ResolveNameAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), cts.Token).ConfigureAwait(false);
            return entry.HostName == ip.ToString() ? null : entry.HostName;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException)
        {
            if (ct.IsCancellationRequested) throw;
            return null; // no reverse DNS record is the normal case on home networks
        }
    }
}
