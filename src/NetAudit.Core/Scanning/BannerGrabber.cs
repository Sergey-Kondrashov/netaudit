using System.Net.Sockets;
using System.Text;

namespace NetAudit.Core.Scanning;

/// <summary>
/// Many services announce themselves as soon as you connect (SSH, FTP, SMTP, Telnet...).
/// Reading that greeting tells us the software and often its version.
/// </summary>
public static class BannerGrabber
{
    private const int MaxBannerLength = 120;
    private static readonly HashSet<int> HttpPorts = new() { 80, 8000, 8080 };
    private static readonly HashSet<int> TalkFirstPorts = new() { 21, 22, 23, 25, 110, 143, 3306 };

    public static async Task<string?> GrabAsync(TcpClient client, int port, TimeSpan timeout, CancellationToken ct)
    {
        if (!HttpPorts.Contains(port) && !TalkFirstPorts.Contains(port)) return null;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            var stream = client.GetStream();
            if (HttpPorts.Contains(port))
            {
                // HTTP servers wait for us to speak first.
                var request = Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\nHost: netaudit\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(request, cts.Token).ConfigureAwait(false);
            }

            var buffer = new byte[1024];
            var read = await stream.ReadAsync(buffer, cts.Token).ConfigureAwait(false);
            var text = Encoding.Latin1.GetString(buffer, 0, read);
            return HttpPorts.Contains(port) ? ExtractHttpSummary(text) : Sanitize(text);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null; // the service stayed silent; that is normal, not an error
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>"HTTP/1.0 200 OK" plus the Server header if the response has one.</summary>
    public static string? ExtractHttpSummary(string response)
    {
        var lines = response.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var status = lines.FirstOrDefault(l => l.StartsWith("HTTP/", StringComparison.Ordinal));
        var server = lines.FirstOrDefault(l => l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase));
        if (status is null) return Sanitize(response);
        return Sanitize(server is null ? status : $"{status} | {server}");
    }

    /// <summary>
    /// Banners come from the network and are therefore untrusted: a hostile device can send
    /// anything. We keep printable ASCII only and cap the length before the text goes into
    /// reports or the terminal (control characters can fake terminal output).
    /// </summary>
    public static string? Sanitize(string raw)
    {
        var firstLine = raw.Split('\n')[0];
        var cleaned = new string(firstLine.Where(c => c is >= ' ' and <= '~').ToArray()).Trim();
        if (cleaned.Length == 0) return null;
        return cleaned.Length > MaxBannerLength ? cleaned[..MaxBannerLength] + "..." : cleaned;
    }
}
