namespace NetAudit.Core.Scanning;

public static class ServiceCatalog
{
    private static readonly Dictionary<int, string> Names = new()
    {
        [21] = "ftp", [22] = "ssh", [23] = "telnet", [25] = "smtp", [53] = "dns",
        [80] = "http", [110] = "pop3", [135] = "msrpc", [139] = "netbios-ssn", [143] = "imap",
        [443] = "https", [445] = "smb", [515] = "lpd", [631] = "ipp", [993] = "imaps",
        [995] = "pop3s", [1433] = "mssql", [3306] = "mysql", [3389] = "rdp", [5432] = "postgresql",
        [5900] = "vnc", [5985] = "winrm", [6379] = "redis", [8000] = "http-alt", [8080] = "http-alt",
        [8443] = "https-alt", [9100] = "jetdirect", [9200] = "elasticsearch", [27017] = "mongodb",
    };

    /// <summary>What we scan by default: the ports that matter for an office or home network.</summary>
    public static IReadOnlyList<int> CommonPorts { get; } = Names.Keys.Order().ToArray();

    public static string NameOf(int port) => Names.GetValueOrDefault(port, "unknown");

    /// <summary>
    /// Parses "common", "22,80,443", "1-1024" or a mix like "22,8000-8100".
    /// Throws <see cref="FormatException"/> on bad input so the CLI can show a clean message.
    /// </summary>
    public static IReadOnlyList<int> ParsePortSpec(string spec)
    {
        if (spec.Trim().Equals("common", StringComparison.OrdinalIgnoreCase))
            return CommonPorts;

        var ports = new SortedSet<int>();
        foreach (var part in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var range = part.Split('-');
            if (range.Length > 2 || !TryPort(range[0], out var from) || !TryPort(range[^1], out var to) || from > to)
                throw new FormatException($"Invalid port specification: '{part}'");
            for (var p = from; p <= to; p++) ports.Add(p);
        }
        if (ports.Count == 0) throw new FormatException("No ports given.");
        return ports.ToArray();
    }

    private static bool TryPort(string text, out int port) =>
        int.TryParse(text, out port) && port is >= 1 and <= 65535;
}
