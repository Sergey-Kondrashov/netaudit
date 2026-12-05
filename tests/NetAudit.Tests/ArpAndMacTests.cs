using NetAudit.Core.Discovery;
using Xunit;

namespace NetAudit.Tests;

public class ArpAndMacTests
{
    [Fact]
    public void Parse_ReadsLinuxProcNetArp()
    {
        const string text = """
            IP address       HW type     Flags       HW address            Mask     Device
            192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
            192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
            """;
        var table = ArpTable.Parse(text);
        Assert.Single(table);
        Assert.Equal("AA:BB:CC:DD:EE:FF", table["192.168.1.1"]);
    }

    [Fact]
    public void Parse_ReadsWindowsArpOutputAndIgnoresMulticast()
    {
        const string text = """
            Interface: 192.168.1.20 --- 0x5
              Internet Address      Physical Address      Type
              192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
              224.0.0.22            01-00-5e-00-00-16     static
              255.255.255.255       ff-ff-ff-ff-ff-ff     static
            """;
        var table = ArpTable.Parse(text);
        Assert.Single(table);
        Assert.Equal("AA:BB:CC:DD:EE:FF", table["192.168.1.1"]);
    }

    [Fact]
    public void Parse_ReadsMacOsOutputWithoutLeadingZeros()
    {
        var table = ArpTable.Parse("? (192.168.1.7) at a:b:c:d:e:f on en0 ifscope [ethernet]");
        Assert.Equal("0A:0B:0C:0D:0E:0F", table["192.168.1.7"]);
    }

    [Fact]
    public void Parse_ReturnsEmptyForGarbage()
    {
        Assert.Empty(ArpTable.Parse("nothing useful here\n\n"));
    }

    [Theory]
    [InlineData("aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF")]
    [InlineData("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF")]
    [InlineData("1:2:3:4:5:6", "01:02:03:04:05:06")]
    [InlineData("not a mac", null)]
    [InlineData("aa:bb:cc:dd:ee", null)]
    public void Normalize_HandlesCommonFormats(string input, string? expected)
    {
        Assert.Equal(expected, MacAddress.Normalize(input));
    }

    [Fact]
    public void OuiLookup_KnowsBuiltinVendorsAndFlagsRandomisedMacs()
    {
        var oui = new OuiLookup();
        Assert.Equal("VMware", oui.Lookup("00:50:56:AA:BB:CC"));
        Assert.Equal(OuiLookup.RandomisedMac, oui.Lookup("DA:A1:19:00:00:01")); // 0xDA has the local bit set
        Assert.Null(oui.Lookup("00:11:22:33:44:55"));
        Assert.Null(oui.Lookup(null));
    }
}
