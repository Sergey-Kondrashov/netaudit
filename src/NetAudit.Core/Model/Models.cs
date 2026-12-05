namespace NetAudit.Core.Model;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3 }

/// <summary>A TCP port that accepted a connection, plus whatever the service told us about itself.</summary>
public sealed class OpenPort
{
    public int Port { get; set; }
    public string Service { get; set; } = "unknown";
    public string? Banner { get; set; }
}

/// <summary>One device found on the network.</summary>
public sealed class Host
{
    public string Ip { get; set; } = "";
    public string? Mac { get; set; }
    public string? Hostname { get; set; }
    public string? Vendor { get; set; }
    public List<OpenPort> OpenPorts { get; set; } = new();

    /// <summary>
    /// Stable identity of a device. IPs come from DHCP and change, MAC addresses do not
    /// (unless randomised), so the MAC wins when we have one.
    /// </summary>
    public string Id => Mac ?? Ip;

    public bool HasPort(int port) => OpenPorts.Any(p => p.Port == port);
}

/// <summary>The result of one scan: everything we know about a network at one point in time.</summary>
public sealed class Inventory
{
    public DateTimeOffset ScannedAt { get; set; }
    public string Network { get; set; } = "";
    public List<Host> Hosts { get; set; } = new();
}

public sealed record Finding(
    Severity Severity,
    string RuleId,
    string Ip,
    string Title,
    string Recommendation);
