using System.Text.RegularExpressions;

namespace NetAudit.Core.Discovery;

public static partial class MacAddress
{
    [GeneratedRegex(@"^[0-9a-fA-F]{1,2}([:-][0-9a-fA-F]{1,2}){5}$")]
    private static partial Regex MacPattern();

    /// <summary>
    /// Returns the MAC as upper-case "AA:BB:CC:DD:EE:FF", or null if the text is not a MAC.
    /// Accepts ':' or '-' separators and missing leading zeros (macOS prints "a:b:c:d:e:f").
    /// </summary>
    public static string? Normalize(string? text)
    {
        if (text is null || !MacPattern().IsMatch(text.Trim())) return null;
        var octets = text.Trim().Split(':', '-').Select(o => o.PadLeft(2, '0').ToUpperInvariant());
        return string.Join(':', octets);
    }

    /// <summary>Broadcast and multicast addresses are never a real device.</summary>
    public static bool IsGroupAddress(string normalized) =>
        (Convert.ToByte(normalized[..2], 16) & 0x01) == 1;

    /// <summary>
    /// Bit 1 of the first octet marks "locally administered" addresses. Phones use these for
    /// privacy (randomised MACs), so the vendor lookup is meaningless for them.
    /// </summary>
    public static bool IsLocallyAdministered(string normalized) =>
        (Convert.ToByte(normalized[..2], 16) & 0x02) == 2;
}
