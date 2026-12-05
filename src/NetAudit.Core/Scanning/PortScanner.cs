using System.Net;
using NetAudit.Core.Model;

namespace NetAudit.Core.Scanning;

public sealed class ScanOptions
{
    public const int DefaultConnectTimeoutMs = 800;
    public const int DefaultMaxConcurrency = 256;

    public IReadOnlyList<int> Ports { get; init; } = ServiceCatalog.CommonPorts;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromMilliseconds(DefaultConnectTimeoutMs);
    public TimeSpan BannerTimeout { get; init; } = TimeSpan.FromMilliseconds(1200);
    /// <summary>Upper bound for simultaneous connection attempts across the whole scan.</summary>
    public int MaxConcurrency { get; init; } = DefaultMaxConcurrency;
}

public sealed class PortScanner
{
    private readonly ScanOptions _options;
    private readonly SemaphoreSlim _slots;

    public PortScanner(ScanOptions options)
    {
        _options = options;
        // One semaphore shared by every host: scanning 200 hosts x 28 ports must not
        // open 5600 sockets at once (that would exhaust file handles and trip IDS alarms).
        _slots = new SemaphoreSlim(options.MaxConcurrency);
    }

    public async Task<List<OpenPort>> ScanAsync(IPAddress address, CancellationToken ct)
    {
        var tasks = _options.Ports.Select(port => ScanPortAsync(address, port, ct)).ToList();
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.Where(r => r is not null).Select(r => r!).OrderBy(r => r.Port).ToList();
    }

    private async Task<OpenPort?> ScanPortAsync(IPAddress address, int port, CancellationToken ct)
    {
        await _slots.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (state, client) = await TcpProbe.ConnectAsync(address, port, _options.ConnectTimeout, ct).ConfigureAwait(false);
            if (state != PortState.Open) return null;

            using (client)
            {
                var banner = await BannerGrabber.GrabAsync(client!, port, _options.BannerTimeout, ct).ConfigureAwait(false);
                return new OpenPort { Port = port, Service = ServiceCatalog.NameOf(port), Banner = banner };
            }
        }
        finally
        {
            _slots.Release();
        }
    }
}
