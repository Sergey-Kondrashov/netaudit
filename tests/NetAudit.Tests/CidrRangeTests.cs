using NetAudit.Core.Net;
using Xunit;

namespace NetAudit.Tests;

public class CidrRangeTests
{
    private static CidrRange Parse(string text)
    {
        Assert.True(CidrRange.TryParse(text, out var range));
        return range!;
    }

    [Theory]
    [InlineData("192.168.1.0/24", 254)]
    [InlineData("10.0.0.0/30", 2)]
    [InlineData("10.0.0.4/31", 2)]
    [InlineData("10.0.0.5/32", 1)]
    [InlineData("10.0.0.5", 1)]
    public void HostCount_ExcludesNetworkAndBroadcastWhereTheyExist(string text, long expected)
    {
        Assert.Equal(expected, Parse(text).HostCount);
    }

    [Fact]
    public void Hosts_SkipsNetworkAndBroadcastAddress()
    {
        var hosts = Parse("192.168.1.0/30").Hosts().Select(h => h.ToString()).ToList();
        Assert.Equal(new[] { "192.168.1.1", "192.168.1.2" }, hosts);
    }

    [Fact]
    public void Hosts_EnumeratesEveryAddressForSlash31()
    {
        var hosts = Parse("10.0.0.4/31").Hosts().Select(h => h.ToString()).ToList();
        Assert.Equal(new[] { "10.0.0.4", "10.0.0.5" }, hosts);
    }

    [Fact]
    public void Hosts_DoesNotOverflowAtTheTopOfTheAddressSpace()
    {
        var hosts = Parse("255.255.255.255/32").Hosts().ToList();
        Assert.Single(hosts);
    }

    [Fact]
    public void TryParse_NormalisesHostBitsToTheNetworkAddress()
    {
        Assert.Equal("192.168.1.0/24", Parse("192.168.1.77/24").ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("192.168.1.0/33")]
    [InlineData("192.168.1.0/-1")]
    [InlineData("192.168.1/24")]
    [InlineData("192.168.1.0/24/8")]
    [InlineData("::1")]
    [InlineData("300.1.1.1/24")]
    public void TryParse_RejectsInvalidInput(string text)
    {
        Assert.False(CidrRange.TryParse(text, out _));
    }

    [Theory]
    [InlineData("192.168.0.0/16", true)]
    [InlineData("10.1.2.0/24", true)]
    [InlineData("172.16.0.0/12", true)]
    [InlineData("172.32.0.0/24", false)]
    [InlineData("127.0.0.0/29", true)]
    [InlineData("8.8.8.0/24", false)]
    [InlineData("10.0.0.0/7", false)] // starts in private space but also covers public addresses
    [InlineData("0.0.0.0/0", false)]
    public void IsPrivate_OnlyTrueWhenTheWholeRangeIsPrivate(string text, bool expected)
    {
        Assert.Equal(expected, Parse(text).IsPrivate);
    }
}
