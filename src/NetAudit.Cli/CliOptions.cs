using NetAudit.Core.Net;
using NetAudit.Core.Scanning;

namespace NetAudit.Cli;

public sealed class UsageException(string message) : Exception(message);

public sealed class CliOptions
{
    public const int DefaultMaxHosts = 1024;

    public required CidrRange Range { get; init; }
    public IReadOnlyList<int> Ports { get; init; } = ServiceCatalog.CommonPorts;
    public int TimeoutMs { get; init; } = 800;
    public int Concurrency { get; init; } = 256;
    public string? BaselinePath { get; init; }
    public string? SavePath { get; init; }
    public string? HtmlPath { get; init; }
    public string? OuiPath { get; init; }
    public bool Authorized { get; init; }
    public int MaxHosts { get; init; } = DefaultMaxHosts;

    public const string Usage = """
        netaudit - inventory and security audit for a network you are allowed to scan

        Usage:
          netaudit scan <network> [options]

        Arguments:
          <network>               IPv4 range in CIDR notation, e.g. 192.168.1.0/24

        Options:
          --ports <spec>          "common" (default), "22,80,443" or "1-1024"
          --timeout <ms>          connect timeout per probe (default 800)
          --concurrency <n>       simultaneous connections (default 256)
          --baseline <file>       compare with an earlier inventory (JSON) to detect changes
          --save <file>           write this scan as JSON (use it as the next baseline)
          --html <file>           write a standalone HTML report
          --oui <file>            CSV with "AABBCC,Vendor" lines for MAC vendor lookup
          --max-hosts <n>         refuse ranges larger than this (default 1024)
          --i-am-authorized       required for ranges outside private address space

        Exit codes: 0 = done, 1 = bad usage or error, 2 = high-severity findings.
        """;

    public static CliOptions Parse(string[] args)
    {
        if (args.Length < 2 || args[0] != "scan")
            throw new UsageException("Expected: netaudit scan <network> [options]");
        if (!CidrRange.TryParse(args[1], out var range) || range is null)
            throw new UsageException($"'{args[1]}' is not a valid IPv4 network (example: 192.168.1.0/24).");

        IReadOnlyList<int> ports = ServiceCatalog.CommonPorts;
        int timeout = 800, concurrency = 256, maxHosts = DefaultMaxHosts;
        string? baseline = null, save = null, html = null, oui = null;
        var authorized = false;

        for (var i = 2; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length
                ? args[++i]
                : throw new UsageException($"Option {args[i]} needs a value.");

            switch (args[i])
            {
                case "--ports":
                    try { ports = ServiceCatalog.ParsePortSpec(Value()); }
                    catch (FormatException ex) { throw new UsageException(ex.Message); }
                    break;
                case "--timeout": timeout = PositiveInt(args[i], Value()); break;
                case "--concurrency": concurrency = PositiveInt(args[i], Value()); break;
                case "--max-hosts": maxHosts = PositiveInt(args[i], Value()); break;
                case "--baseline": baseline = Value(); break;
                case "--save": save = Value(); break;
                case "--html": html = Value(); break;
                case "--oui": oui = Value(); break;
                case "--i-am-authorized": authorized = true; break;
                default: throw new UsageException($"Unknown option '{args[i]}'.");
            }
        }

        if (!range.IsPrivate && !authorized)
            throw new UsageException(
                $"{range} is not a private network. Scanning networks you do not own can be illegal. " +
                "If you have written permission, add --i-am-authorized.");
        if (range.HostCount > maxHosts)
            throw new UsageException(
                $"{range} has {range.HostCount} addresses, more than --max-hosts ({maxHosts}). Use a smaller range or raise the limit.");

        return new CliOptions
        {
            Range = range, Ports = ports, TimeoutMs = timeout, Concurrency = concurrency,
            BaselinePath = baseline, SavePath = save, HtmlPath = html, OuiPath = oui,
            Authorized = authorized, MaxHosts = maxHosts,
        };
    }

    private static int PositiveInt(string option, string text) =>
        int.TryParse(text, out var n) && n > 0
            ? n
            : throw new UsageException($"{option} expects a positive number, got '{text}'.");
}
