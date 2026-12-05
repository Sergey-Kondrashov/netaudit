using System.Net;
using System.Net.Sockets;

namespace NetAudit.Core.Scanning;

public enum PortState
{
    /// <summary>The handshake completed: something is listening.</summary>
    Open,
    /// <summary>The host answered with RST: nothing listens, but the host is definitely alive.</summary>
    Closed,
    /// <summary>No answer in time: a firewall is dropping packets, or the host is down.</summary>
    Filtered,
}

public static class TcpProbe
{
    /// <summary>
    /// Tries a full TCP connect. On <see cref="PortState.Open"/> the caller owns the returned
    /// client and must dispose it. We use a normal connect (not a SYN scan) because that needs
    /// no raw sockets, so it works without admin rights on any OS.
    /// </summary>
    public static async Task<(PortState State, TcpClient? Client)> ConnectAsync(
        IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        var client = new TcpClient();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        try
        {
            await client.ConnectAsync(address, port, timeoutCts.Token).ConfigureAwait(false);
            return (PortState.Open, client);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            client.Dispose();
            return (PortState.Filtered, null); // our own timeout fired, not the user's Ctrl+C
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            client.Dispose();
            return (PortState.Closed, null);
        }
        catch (SocketException)
        {
            // Network unreachable, host unreachable, ...: treat the same as no answer.
            client.Dispose();
            return (PortState.Filtered, null);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }
}
