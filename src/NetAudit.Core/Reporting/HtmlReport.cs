using System.Net;
using System.Text;
using NetAudit.Core.Model;

namespace NetAudit.Core.Reporting;

public static class HtmlReport
{
    public static string Render(Inventory inventory, IReadOnlyList<Finding> findings)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine($"<title>Network audit - {E(inventory.Network)}</title><style>{Css}</style></head><body><main>");
        sb.AppendLine($"<h1>Network audit: {E(inventory.Network)}</h1>");
        sb.AppendLine($"<p class=\"meta\">{inventory.Hosts.Count} device(s) &middot; scanned {inventory.ScannedAt:yyyy-MM-dd HH:mm} UTC &middot; {findings.Count} finding(s)</p>");

        sb.AppendLine("<h2>Findings</h2>");
        if (findings.Count == 0) sb.AppendLine("<p>No findings.</p>");
        foreach (var f in findings)
        {
            var level = f.Severity.ToString().ToLowerInvariant();
            sb.AppendLine($"<div class=\"finding {level}\"><span class=\"badge\">{E(f.Severity.ToString())}</span> " +
                          $"<strong>{E(f.Ip)}</strong> {E(f.Title)} <span class=\"rule\">{E(f.RuleId)}</span>" +
                          $"<div class=\"fix\">{E(f.Recommendation)}</div></div>");
        }

        sb.AppendLine("<h2>Inventory</h2><div class=\"scroll\"><table><thead><tr>" +
                      "<th>IP</th><th>MAC</th><th>Hostname</th><th>Vendor</th><th>Open ports</th></tr></thead><tbody>");
        foreach (var h in inventory.Hosts)
        {
            // Banners are text from the network, so they are encoded like any untrusted input.
            var ports = string.Join("<br>", h.OpenPorts.Select(p =>
                $"{p.Port}/{E(p.Service)}" + (p.Banner is null ? "" : $" <span class=\"banner\">{E(p.Banner)}</span>")));
            sb.AppendLine($"<tr><td>{E(h.Ip)}</td><td>{E(h.Mac ?? "-")}</td><td>{E(h.Hostname ?? "-")}</td>" +
                          $"<td>{E(h.Vendor ?? "-")}</td><td>{(ports.Length == 0 ? "-" : ports)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div></main></body></html>");
        return sb.ToString();
    }

    private static string E(string? text) => WebUtility.HtmlEncode(text ?? "");

    private const string Css = """
        :root{--bg:#fff;--fg:#1c1f24;--muted:#5f6772;--line:#d9dde3;--high:#b42318;--medium:#b54708;--low:#175cd3;--info:#5f6772}
        @media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e6e8eb;--muted:#9aa3ae;--line:#2c323a;--high:#ff8a80;--medium:#ffb86b;--low:#7ab2ff;--info:#9aa3ae}}
        body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
        main{max-width:960px;margin:0 auto;padding:24px 16px}
        .meta{color:var(--muted)}
        .finding{border-left:4px solid var(--info);padding:6px 12px;margin:8px 0;border-bottom:1px solid var(--line)}
        .finding.high{border-color:var(--high)}.finding.medium{border-color:var(--medium)}.finding.low{border-color:var(--low)}
        .badge{font-size:12px;font-weight:600;text-transform:uppercase;margin-right:6px}
        .high .badge{color:var(--high)}.medium .badge{color:var(--medium)}.low .badge{color:var(--low)}
        .rule{color:var(--muted);font-size:12px}.fix{color:var(--muted)}
        .scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
        th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
        .banner{color:var(--muted);font-family:ui-monospace,monospace;font-size:12px}
        """;
}
