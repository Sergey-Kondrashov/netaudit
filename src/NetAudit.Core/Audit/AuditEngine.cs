using System.Net;
using NetAudit.Core.Model;
using NetAudit.Core.Net;

namespace NetAudit.Core.Audit;

public sealed class AuditEngine
{
    private readonly IReadOnlyList<IAuditRule> _rules;

    public AuditEngine(IEnumerable<IAuditRule> rules) => _rules = rules.ToList();

    public static AuditEngine CreateDefault() => new(new IAuditRule[]
    {
        new CleartextProtocolRule(),
        new RemoteAdminRule(),
        new DatabaseExposureRule(),
        new HttpWithoutHttpsRule(),
        new LegacySshRule(),
        new UnidentifiedDeviceRule(),
        new NewDeviceRule(),
        new MissingDeviceRule(),
        new NewServiceRule(),
    });

    /// <summary>All findings, worst first, then by address so the output is stable between runs.</summary>
    public List<Finding> Run(AuditContext context) =>
        _rules.SelectMany(r => r.Evaluate(context))
              .OrderByDescending(f => f.Severity)
              .ThenBy(f => IPAddress.TryParse(f.Ip, out var ip) ? CidrRange.ToUInt(ip) : 0)
              .ThenBy(f => f.RuleId, StringComparer.Ordinal)
              .ToList();
}
