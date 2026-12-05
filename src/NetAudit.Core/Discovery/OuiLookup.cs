namespace NetAudit.Core.Discovery;

/// <summary>
/// Maps the first three bytes of a MAC (the OUI) to the company that registered it.
/// The built-in table is deliberately tiny. For a full list, download the IEEE registry
/// and load it with <see cref="LoadCsv"/>.
/// </summary>
public sealed class OuiLookup
{
    private static readonly Dictionary<string, string> Builtin = new()
    {
        ["B8:27:EB"] = "Raspberry Pi Foundation",
        ["DC:A6:32"] = "Raspberry Pi Trading",
        ["E4:5F:01"] = "Raspberry Pi Trading",
        ["00:50:56"] = "VMware",
        ["00:0C:29"] = "VMware",
        ["08:00:27"] = "VirtualBox",
        ["52:54:00"] = "QEMU/KVM",
        ["00:15:5D"] = "Microsoft Hyper-V",
    };

    private readonly Dictionary<string, string> _table = new(Builtin);

    /// <summary>Adds entries from a CSV file with lines like "AABBCC,Vendor Name".</summary>
    public void LoadCsv(string path)
    {
        foreach (var line in File.ReadLines(path))
        {
            var comma = line.IndexOf(',');
            if (comma != 6) continue; // skips the header and anything malformed
            var prefix = line[..6].ToUpperInvariant();
            var vendor = line[(comma + 1)..].Trim().Trim('"');
            if (prefix.All(Uri.IsHexDigit) && vendor.Length > 0)
                _table[$"{prefix[..2]}:{prefix[2..4]}:{prefix[4..6]}"] = vendor;
        }
    }

    /// <summary>Returned by <see cref="Lookup"/> instead of a vendor for locally administered MACs.</summary>
    public const string RandomisedMac = "(randomised MAC)";

    /// <summary>Vendor name, <see cref="RandomisedMac"/>, or null when the OUI is unknown.</summary>
    public string? Lookup(string? normalizedMac)
    {
        if (normalizedMac is null) return null;
        if (MacAddress.IsLocallyAdministered(normalizedMac)) return RandomisedMac;
        return _table.GetValueOrDefault(normalizedMac[..8]);
    }
}
