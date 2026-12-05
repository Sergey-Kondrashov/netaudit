using NetAudit.Core.Model;

namespace NetAudit.Core.Audit;

/// <summary>Compares two scans of the same network to see what changed in between.</summary>
public static class InventoryDiff
{
    /// <summary>
    /// Finds the same physical device in another scan. A MAC match is conclusive. Without MACs
    /// (different subnet, or ARP unavailable) we fall back to the IP, but only when neither side
    /// has a MAC that could contradict it.
    /// </summary>
    public static Host? FindMatch(Inventory inventory, Host host) =>
        inventory.Hosts.FirstOrDefault(other =>
            host.Mac is not null && other.Mac is not null
                ? host.Mac == other.Mac
                : host.Ip == other.Ip);

    public static IEnumerable<Host> Added(Inventory baseline, Inventory current) =>
        current.Hosts.Where(h => FindMatch(baseline, h) is null);

    public static IEnumerable<Host> Removed(Inventory baseline, Inventory current) =>
        baseline.Hosts.Where(h => FindMatch(current, h) is null);

    /// <summary>Ports that are open now but were not open on the same device in the baseline.</summary>
    public static IEnumerable<(Host Host, OpenPort Port)> NewlyOpened(Inventory baseline, Inventory current)
    {
        foreach (var host in current.Hosts)
        {
            var before = FindMatch(baseline, host);
            if (before is null) continue; // brand-new devices are reported as "added" instead
            foreach (var port in host.OpenPorts.Where(p => !before.HasPort(p.Port)))
                yield return (host, port);
        }
    }
}
