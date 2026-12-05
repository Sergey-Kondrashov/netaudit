using NetAudit.Core.Discovery;
using NetAudit.Core.Model;

namespace NetAudit.Core.Audit;

/// <summary>What a rule gets to look at: the scan just made, and optionally an earlier one to compare with.</summary>
public sealed record AuditContext(Inventory Current, Inventory? Baseline);

public interface IAuditRule
{
    string Id { get; }
    IEnumerable<Finding> Evaluate(AuditContext context);
}

/// <summary>Base for rules that judge each host on its own.</summary>
public abstract class PerHostRule : IAuditRule
{
    public abstract string Id { get; }
    protected abstract IEnumerable<Finding> EvaluateHost(Host host);

    public IEnumerable<Finding> Evaluate(AuditContext context) =>
        context.Current.Hosts.SelectMany(EvaluateHost);
}

/// <summary>Telnet and FTP send passwords in plain text; anyone on the network can read them.</summary>
public sealed class CleartextProtocolRule : PerHostRule
{
    public override string Id => "NET001";

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        if (host.HasPort(23))
            yield return new(Severity.High, Id, host.Ip, "Telnet is open (port 23)",
                "Telnet sends logins unencrypted. Disable it and use SSH instead.");
        if (host.HasPort(21))
            yield return new(Severity.Medium, Id, host.Ip, "FTP is open (port 21)",
                "FTP sends logins unencrypted. Switch to SFTP or FTPS, or disable it.");
    }
}

/// <summary>Remote-control services are a favourite target for password guessing and exploits.</summary>
public sealed class RemoteAdminRule : PerHostRule
{
    public override string Id => "NET002";

    private static readonly (int Port, string Name, Severity Level, string Advice)[] Services =
    {
        (3389, "RDP", Severity.Medium, "Allow RDP only through a VPN or from known addresses, and require Network Level Authentication."),
        (5900, "VNC", Severity.Medium, "VNC is often weakly protected. Tunnel it through SSH/VPN or turn it off."),
        (5985, "WinRM", Severity.Low, "Make sure WinRM is limited to administrators and management hosts."),
        (445, "SMB", Severity.Low, "Normal on Windows machines, but verify that SMBv1 is disabled and shares need authentication."),
    };

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        foreach (var s in Services.Where(s => host.HasPort(s.Port)))
            yield return new(s.Level, Id, host.Ip, $"{s.Name} is reachable (port {s.Port})", s.Advice);
    }
}

/// <summary>Databases should only talk to the application servers that use them.</summary>
public sealed class DatabaseExposureRule : PerHostRule
{
    public override string Id => "NET003";

    private static readonly (int Port, string Name, Severity Level)[] Databases =
    {
        (6379, "Redis", Severity.High),         // no password by default
        (27017, "MongoDB", Severity.High),      // historically no auth by default
        (9200, "Elasticsearch", Severity.High), // same
        (1433, "SQL Server", Severity.Medium),
        (3306, "MySQL/MariaDB", Severity.Medium),
        (5432, "PostgreSQL", Severity.Medium),
    };

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        foreach (var d in Databases.Where(d => host.HasPort(d.Port)))
            yield return new(d.Level, Id, host.Ip, $"{d.Name} is reachable from the network (port {d.Port})",
                "Bind the database to localhost or restrict it with a firewall to the hosts that need it, and require authentication.");
    }
}

/// <summary>A web server on port 80 with no HTTPS sibling serves everything in clear text.</summary>
public sealed class HttpWithoutHttpsRule : PerHostRule
{
    public override string Id => "NET004";

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        if (host.HasPort(80) && !host.HasPort(443) && !host.HasPort(8443))
            yield return new(Severity.Low, Id, host.Ip, "Web interface on HTTP only (port 80)",
                "Enable HTTPS, especially if the page has a login form.");
    }
}

/// <summary>SSH protocol 1 has known cryptographic flaws. "SSH-1.99" means v2 with v1 fallback and is not flagged.</summary>
public sealed class LegacySshRule : PerHostRule
{
    public override string Id => "NET005";

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        var banner = host.OpenPorts.FirstOrDefault(p => p.Port == 22)?.Banner;
        if (banner is not null && banner.StartsWith("SSH-1.", StringComparison.Ordinal) && !banner.StartsWith("SSH-1.99", StringComparison.Ordinal))
            yield return new(Severity.High, Id, host.Ip, $"Obsolete SSH protocol version ({banner})",
                "Upgrade the SSH server and allow protocol 2 only.");
    }
}

/// <summary>A device we cannot name is a device nobody is responsible for.</summary>
public sealed class UnidentifiedDeviceRule : PerHostRule
{
    public override string Id => "DEV001";

    protected override IEnumerable<Finding> EvaluateHost(Host host)
    {
        var hasName = !string.IsNullOrEmpty(host.Hostname);
        var knownVendor = !string.IsNullOrEmpty(host.Vendor) && host.Vendor != OuiLookup.RandomisedMac;
        if (!hasName && !knownVendor)
            yield return new(Severity.Info, Id, host.Ip, "Device cannot be identified (no hostname, unknown vendor)",
                "Find out what this is and record an owner for it in your asset list.");
    }
}

/// <summary>Drift detection: devices that appeared since the baseline scan.</summary>
public sealed class NewDeviceRule : IAuditRule
{
    public string Id => "DEV002";

    public IEnumerable<Finding> Evaluate(AuditContext context)
    {
        if (context.Baseline is null) yield break;
        foreach (var host in InventoryDiff.Added(context.Baseline, context.Current))
            yield return new(Severity.Medium, Id, host.Ip, $"New device since the baseline ({host.Id})",
                "Check that this device is authorised. If it is, update the baseline.");
    }
}

/// <summary>Devices that were in the baseline but did not answer this time.</summary>
public sealed class MissingDeviceRule : IAuditRule
{
    public string Id => "DEV003";

    public IEnumerable<Finding> Evaluate(AuditContext context)
    {
        if (context.Baseline is null) yield break;
        foreach (var host in InventoryDiff.Removed(context.Baseline, context.Current))
            yield return new(Severity.Info, Id, host.Ip, $"Device from the baseline did not respond ({host.Id})",
                "It may simply be switched off. If it was retired, update the baseline.");
    }
}

/// <summary>Drift detection: a service that was not there before.</summary>
public sealed class NewServiceRule : IAuditRule
{
    public string Id => "DEV004";

    public IEnumerable<Finding> Evaluate(AuditContext context)
    {
        if (context.Baseline is null) yield break;
        foreach (var (host, port) in InventoryDiff.NewlyOpened(context.Baseline, context.Current))
            yield return new(Severity.Medium, Id, host.Ip, $"New open port {port.Port}/{port.Service} since the baseline",
                "Confirm that someone installed this service on purpose.");
    }
}
