using NetAudit.Core.Model;

namespace NetAudit.Core.Reporting;

public static class ConsoleReport
{
    public static void Write(TextWriter output, Inventory inventory, IReadOnlyList<Finding> findings)
    {
        output.WriteLine();
        output.WriteLine($"Inventory of {inventory.Network} - {inventory.Hosts.Count} device(s), scanned {inventory.ScannedAt:yyyy-MM-dd HH:mm} UTC");
        output.WriteLine();

        var rows = inventory.Hosts.Select(h => new[]
        {
            h.Ip,
            h.Mac ?? "-",
            h.Hostname ?? "-",
            h.Vendor ?? "-",
            h.OpenPorts.Count == 0 ? "-" : string.Join(",", h.OpenPorts.Select(p => p.Port)),
        }).ToList();
        WriteTable(output, new[] { "IP", "MAC", "Hostname", "Vendor", "Open ports" }, rows);

        output.WriteLine();
        if (findings.Count == 0)
        {
            output.WriteLine("Audit: no findings.");
            return;
        }

        output.WriteLine($"Audit: {findings.Count} finding(s)");
        foreach (var f in findings)
        {
            output.WriteLine($"  [{f.Severity.ToString().ToUpperInvariant(),-6}] {f.Ip,-15} {f.Title}  ({f.RuleId})");
            output.WriteLine($"           -> {f.Recommendation}");
        }
    }

    internal static void WriteTable(TextWriter output, string[] header, List<string[]> rows)
    {
        var widths = header.Select((h, i) => Math.Max(h.Length, rows.Select(r => r[i].Length).DefaultIfEmpty(0).Max())).ToArray();
        string Line(string[] cells) => string.Join("  ", cells.Select((c, i) => c.PadRight(widths[i]))).TrimEnd();

        output.WriteLine(Line(header));
        output.WriteLine(string.Join("  ", widths.Select(w => new string('-', w))));
        foreach (var row in rows) output.WriteLine(Line(row));
    }
}
