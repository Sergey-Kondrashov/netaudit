using NetAudit.Core.Audit;
using NetAudit.Core.Model;
using NetAudit.Core.Reporting;
using Xunit;

namespace NetAudit.Tests;

public class AuditTests
{
    private static Host MakeHost(string ip, string? mac = "AA:BB:CC:00:00:01", params (int Port, string? Banner)[] ports) => new()
    {
        Ip = ip,
        Mac = mac,
        Hostname = "pc-" + ip,
        OpenPorts = ports.Select(p => new OpenPort { Port = p.Port, Service = ServiceCatalog_Name(p.Port), Banner = p.Banner }).ToList(),
    };

    private static string ServiceCatalog_Name(int port) => NetAudit.Core.Scanning.ServiceCatalog.NameOf(port);

    private static Inventory MakeInventory(params Host[] hosts) => new() { Network = "10.0.0.0/24", Hosts = hosts.ToList() };

    private static List<Finding> Audit(Inventory current, Inventory? baseline = null) =>
        AuditEngine.CreateDefault().Run(new AuditContext(current, baseline));

    [Fact]
    public void Telnet_IsHighSeverity()
    {
        var findings = Audit(MakeInventory(MakeHost("10.0.0.5", ports: (23, null))));
        var f = Assert.Single(findings);
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal("NET001", f.RuleId);
    }

    [Fact]
    public void Ftp_IsMedium()
    {
        var findings = Audit(MakeInventory(MakeHost("10.0.0.5", ports: (21, null))));
        Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
    }

    [Fact]
    public void HttpWithoutHttps_IsFlagged_ButNotWhenHttpsIsPresent()
    {
        Assert.Contains(Audit(MakeInventory(MakeHost("10.0.0.5", ports: (80, null)))), f => f.RuleId == "NET004");
        Assert.DoesNotContain(Audit(MakeInventory(MakeHost("10.0.0.5", ports: new[] { (80, (string?)null), (443, (string?)null) }))), f => f.RuleId == "NET004");
    }

    [Theory]
    [InlineData("SSH-1.5-OldSSH", true)]
    [InlineData("SSH-1.99-OpenSSH_3.9", false)]
    [InlineData("SSH-2.0-OpenSSH_9.6", false)]
    public void LegacySsh_OnlyFlagsProtocolVersionOne(string banner, bool flagged)
    {
        var findings = Audit(MakeInventory(MakeHost("10.0.0.5", ports: (22, banner))));
        Assert.Equal(flagged, findings.Any(f => f.RuleId == "NET005"));
    }

    [Fact]
    public void Redis_IsHighButPostgresIsMedium()
    {
        Assert.Equal(Severity.High, Assert.Single(Audit(MakeInventory(MakeHost("10.0.0.5", ports: (6379, null))))).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Audit(MakeInventory(MakeHost("10.0.0.5", ports: (5432, null))))).Severity);
    }

    [Fact]
    public void CleanHost_HasNoFindings()
    {
        Assert.Empty(Audit(MakeInventory(MakeHost("10.0.0.5", ports: new[] { (22, (string?)"SSH-2.0-OpenSSH_9.6"), (443, (string?)null) }))));
    }

    [Fact]
    public void UnnamedHostWithUnknownVendor_IsReportedAsInfo()
    {
        var host = MakeHost("10.0.0.9");
        host.Hostname = null;
        var f = Assert.Single(Audit(MakeInventory(host)));
        Assert.Equal("DEV001", f.RuleId);
        Assert.Equal(Severity.Info, f.Severity);
    }

    [Fact]
    public void Findings_AreSortedWorstFirst()
    {
        var findings = Audit(MakeInventory(
            MakeHost("10.0.0.2", ports: (80, null)),
            MakeHost("10.0.0.3", "AA:BB:CC:00:00:03", (23, null))));
        Assert.Equal(new[] { Severity.High, Severity.Low }, findings.Select(f => f.Severity));
    }

    [Fact]
    public void Baseline_NewDeviceIsMedium_MissingDeviceIsInfo()
    {
        var baseline = MakeInventory(MakeHost("10.0.0.1", "AA:BB:CC:00:00:01"), MakeHost("10.0.0.2", "AA:BB:CC:00:00:02"));
        var current = MakeInventory(MakeHost("10.0.0.1", "AA:BB:CC:00:00:01"), MakeHost("10.0.0.3", "AA:BB:CC:00:00:03"));

        var findings = Audit(current, baseline);

        var added = Assert.Single(findings, f => f.RuleId == "DEV002");
        Assert.Equal(Severity.Medium, added.Severity);
        Assert.Equal("10.0.0.3", added.Ip);
        var missing = Assert.Single(findings, f => f.RuleId == "DEV003");
        Assert.Equal("10.0.0.2", missing.Ip);
    }

    [Fact]
    public void Baseline_SameDeviceWithNewIpIsNotReportedAsNew()
    {
        var baseline = MakeInventory(MakeHost("10.0.0.10", "AA:BB:CC:00:00:01"));
        var current = MakeInventory(MakeHost("10.0.0.99", "AA:BB:CC:00:00:01")); // DHCP gave it another address

        var findings = Audit(current, baseline);

        Assert.DoesNotContain(findings, f => f.RuleId is "DEV002" or "DEV003");
    }

    [Fact]
    public void Baseline_NewlyOpenedPortIsReported()
    {
        var baseline = MakeInventory(MakeHost("10.0.0.1", ports: (22, "SSH-2.0-x")));
        var current = MakeInventory(MakeHost("10.0.0.1", ports: new[] { (22, (string?)"SSH-2.0-x"), (3389, (string?)null) }));

        var findings = Audit(current, baseline);

        var f = Assert.Single(findings, f => f.RuleId == "DEV004");
        Assert.Contains("3389", f.Title);
    }

    [Fact]
    public void NoBaseline_MeansNoDriftFindings()
    {
        var findings = Audit(MakeInventory(MakeHost("10.0.0.1", ports: (22, "SSH-2.0-x"))));
        Assert.DoesNotContain(findings, f => f.RuleId.StartsWith("DEV00") && f.RuleId != "DEV001");
    }

    [Fact]
    public void Inventory_SurvivesAJsonRoundTrip()
    {
        var original = MakeInventory(MakeHost("10.0.0.1", ports: (22, "SSH-2.0-x")));
        original.ScannedAt = new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

        var copy = InventoryStore.FromJson(InventoryStore.ToJson(original));

        Assert.Equal(original.Network, copy.Network);
        Assert.Equal(original.ScannedAt, copy.ScannedAt);
        var host = Assert.Single(copy.Hosts);
        Assert.Equal("10.0.0.1", host.Ip);
        Assert.Equal("SSH-2.0-x", Assert.Single(host.OpenPorts).Banner);
    }

    [Fact]
    public void HtmlReport_EncodesUntrustedBannerText()
    {
        var host = MakeHost("10.0.0.1", ports: (22, "<script>alert(1)</script>"));
        var html = HtmlReport.Render(MakeInventory(host), new List<Finding>());

        Assert.DoesNotContain("<script>alert", html);
        Assert.Contains("&lt;script&gt;", html);
    }
}
