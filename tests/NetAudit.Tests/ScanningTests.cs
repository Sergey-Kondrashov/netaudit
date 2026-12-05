using NetAudit.Core.Scanning;
using Xunit;

namespace NetAudit.Tests;

public class ScanningTests
{
    [Fact]
    public void ParsePortSpec_HandlesListsAndRangesWithoutDuplicates()
    {
        Assert.Equal(new[] { 22, 80, 443, 8000, 8001, 8002 }, ServiceCatalog.ParsePortSpec("443, 22,80,8000-8002,22"));
    }

    [Fact]
    public void ParsePortSpec_CommonReturnsTheDefaultList()
    {
        Assert.Equal(ServiceCatalog.CommonPorts, ServiceCatalog.ParsePortSpec("COMMON"));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("65536")]
    [InlineData("abc")]
    [InlineData("100-50")]
    [InlineData("1-2-3")]
    [InlineData("")]
    public void ParsePortSpec_ThrowsOnInvalidInput(string spec)
    {
        Assert.Throws<FormatException>(() => ServiceCatalog.ParsePortSpec(spec));
    }

    [Fact]
    public void Sanitize_DropsControlAndNonAsciiBytes()
    {
        Assert.Equal("login:", BannerGrabber.Sanitize("ÿý\u0018login:\r\n"));
    }

    [Fact]
    public void Sanitize_ReturnsNullWhenNothingPrintableRemains()
    {
        Assert.Null(BannerGrabber.Sanitize("ÿû\u0001\r\n"));
    }

    [Fact]
    public void Sanitize_StripsTerminalEscapeSequencesAndTruncates()
    {
        var banner = BannerGrabber.Sanitize("\u001b[31mSSH-2.0-" + new string('x', 300));
        Assert.NotNull(banner);
        Assert.DoesNotContain('\u001b', banner!);
        Assert.True(banner!.Length <= 123);
    }

    [Fact]
    public void ExtractHttpSummary_KeepsStatusAndServerHeader()
    {
        var summary = BannerGrabber.ExtractHttpSummary("HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.18\r\n\r\n");
        Assert.Equal("HTTP/1.1 200 OK | Server: nginx/1.18", summary);
    }
}
