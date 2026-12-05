using System.Net;
using System.Net.NetworkInformation;
using NetAudit.Core.Scanning;

namespace NetAudit.Core.Discovery;

/// <summary>
/// Finds out which addresses in a range belong to a live machine. ICMP ping alone is not
/// enough: Windows firewalls drop it by default. So a host also counts as alive if it
/// answers a TCP probe, including with a refusal (RST), which proves something is there.
/// </summary>
public sealed class HostDiscovery
{
    private static readonly int[] ProbePorts = { 443, 80, 22, 445, 3389 };
    private readonly TimeSpan _timeout;
    private readonly SemaphoreSlim _slots;

    public HostDiscovery(TimeSpan timeout, int maxConcurrency)
    {
        _timeout = timeout;
        _slots = new SemaphoreSlim(maxConcurrency);
    }

    public async Task<List<IPAddress>> FindAliveAsync(
        IEnumerable<IPAddress> candidates, Action<int>? onChecked, CancellationToken ct)
    {
        var tasks = candidates.Select(async ip =>
        {
            await _slots.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                return await IsAliveAsync(ip, ct).ConfigureAwait(false) ? ip : null;
            }
            finally
            {
                _slots.Release();
                onChecked?.Invoke(1);
            }
        }).ToList();

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.Where(ip => ip is not null).Select(ip => ip!).ToList();
    }

    private async Task<bool> IsAliveAsync(IPAddress ip, CancellationToken ct)
    {
        if (await PingAsync(ip).ConfigureAwait(false)) return true;

        foreach (var port in ProbePorts)
        {
            var (state, client) = await TcpProbe.ConnectAsync(ip, port, _timeout, ct).ConfigureAwait(false);
            client?.Dispose();
            if (state is PortState.Open or PortState.Closed) return true;
        }
        return false;
    }

    private async Task<bool> PingAsync(IPAddress ip)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(ip, _timeout).ConfigureAwait(false);
            return reply.Status == IPStatus.Success;
        }
        catch (Exception ex) when (ex is PingException or PlatformNotSupportedException or InvalidOperationException)
        {
            return false; // e.g. no permission or no ping binary: fall back to the TCP probes
        }
    }
}
