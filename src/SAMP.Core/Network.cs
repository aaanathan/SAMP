using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SAMP.Core;

/// <summary>An inclusive address range of one family. IPv4 and IPv6 are both held as 128-bit numbers (IPv4 in the low 32 bits).</summary>
public readonly record struct AddrRange(bool V6, UInt128 Start, UInt128 End);

public sealed record NetworkParseResult(IReadOnlyList<AddrRange> Ranges, IReadOnlyList<string> Errors, IReadOnlyList<string> Canonical);

/// <summary>
/// Works out which destinations the "block internet" rule has to cover. The Admin lists the networks that must stay
/// reachable (the local subnets, an internal proxy, a cloud endpoint…); the rule blocks everything else that is public.
/// </summary>
public static class NetworkRanges
{
    /// <summary>
    /// What "local" means unless the Admin changes it: the private (RFC 1918) ranges, plus the APIPA / link-local range 169.254.0.0/16
    /// that Windows gives itself when no DHCP server answers, so a PC on such a network is never cut off from its neighbours.
    /// (APIPA is also in <see cref="BuiltInAllowed"/>, so it stays reachable even if an Admin saves a list without it.)
    /// </summary>
    public static readonly IReadOnlyList<string> DefaultAllowed = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"];

    /// <summary>Always reachable and not editable: this host, link-local, multicast and the reserved/broadcast block.</summary>
    public static readonly IReadOnlyList<string> BuiltInAllowed = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"];

    private static readonly UInt128 V4Max = uint.MaxValue;
    // Only global-unicast IPv6 (2000::/3) is "the internet"; loopback, link-local (fe80::), unique-local (fc00::) and multicast are left alone.
    private static readonly UInt128 V6GlobalStart = (UInt128)0x2000 << 112;
    private static readonly UInt128 V6GlobalEnd = ((UInt128)0x3FFF << 112) | (((UInt128)1 << 112) - 1);

    /// <summary>Parses one entry per line (or separated by commas / semicolons). Forms: <c>10.0.0.0/8</c>, <c>172.31.18.136</c>, <c>10.1.0.1-10.1.0.9</c>, <c>fd00::/8</c>. "#" starts a comment.</summary>
    public static NetworkParseResult Parse(string? text)
    {
        var ranges = new List<AddrRange>();
        var errors = new List<string>();
        var canonical = new List<string>();
        foreach (var rawLine in (text ?? "").Split('\n', '\r'))
        {
            var line = rawLine;
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash];
            foreach (var token in line.Split([',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryParseToken(token, out var range, out var canon)) { ranges.Add(range); canonical.Add(canon); }
                else errors.Add(token);
            }
        }
        return new NetworkParseResult(ranges, errors, canonical);
    }

    public static bool TryParseToken(string token, out AddrRange range, out string canonical)
    {
        range = default; canonical = "";
        token = token.Trim();
        var dash = token.IndexOf('-');
        if (dash > 0)
        {
            if (!TryAddress(token[..dash], out var a, out var v6a) || !TryAddress(token[(dash + 1)..], out var b, out var v6b) || v6a != v6b || a > b) return false;
            range = new AddrRange(v6a, a, b);
            canonical = $"{Text(a, v6a)}-{Text(b, v6b)}";
            return true;
        }

        var slash = token.IndexOf('/');
        var addrPart = slash >= 0 ? token[..slash] : token;
        if (!TryAddress(addrPart, out var addr, out var v6)) return false;
        var bits = v6 ? 128 : 32;
        var prefix = bits;
        if (slash >= 0)
        {
            var p = token[(slash + 1)..];
            if (!int.TryParse(p, out prefix) || prefix < 0 || prefix > bits)
            {
                // also accept a dotted mask, e.g. 10.0.0.0/255.0.0.0
                if (v6 || !IPAddress.TryParse(p, out var mask) || mask.AddressFamily != AddressFamily.InterNetwork || !MaskToPrefix(mask, out prefix)) return false;
            }
        }
        var hostBits = bits - prefix;
        var hostMask = hostBits == 0 ? UInt128.Zero : (hostBits >= 128 ? UInt128.MaxValue : ((UInt128)1 << hostBits) - 1);
        var start = addr & ~hostMask;
        var end = start | hostMask;
        if (!v6) end &= V4Max;
        range = new AddrRange(v6, start, end);
        canonical = prefix == bits ? Text(addr, v6) : $"{Text(start, v6)}/{prefix}";
        return true;
    }

    /// <summary>The user's list, or the private ranges when nothing has been saved yet, as one entry per line.</summary>
    public static string DefaultText() => string.Join(Environment.NewLine, DefaultAllowed);

    /// <summary>The firewall "remote addresses" value for the block rule: the public space minus the built-in and the Admin's allowed networks. Empty when nothing is left to block.</summary>
    public static string BlockedFirewallString(IEnumerable<AddrRange> adminAllowed)
    {
        var allowed = adminAllowed.Concat(Parse(string.Join('\n', BuiltInAllowed)).Ranges).ToList();
        var parts = new List<string>();
        parts.AddRange(Complement(allowed.Where(r => !r.V6), 0, V4Max, v6: false).Select(r => Format(r)));
        parts.AddRange(Complement(allowed.Where(r => r.V6), V6GlobalStart, V6GlobalEnd, v6: true).Select(r => Format(r)));
        return string.Join(",", parts);
    }

    /// <summary>Merges overlapping and adjacent ranges of one family.</summary>
    public static List<AddrRange> Merge(IEnumerable<AddrRange> ranges)
    {
        var sorted = ranges.OrderBy(r => r.V6).ThenBy(r => r.Start).ToList();
        var merged = new List<AddrRange>();
        foreach (var r in sorted)
        {
            if (merged.Count > 0 && merged[^1].V6 == r.V6 && (r.Start <= merged[^1].End || r.Start - merged[^1].End == 1))
            {
                if (r.End > merged[^1].End) merged[^1] = merged[^1] with { End = r.End };
            }
            else merged.Add(r);
        }
        return merged;
    }

    /// <summary>The ranges inside [lo, hi] that none of <paramref name="allowed"/> covers.</summary>
    public static List<AddrRange> Complement(IEnumerable<AddrRange> allowed, UInt128 lo, UInt128 hi, bool v6)
    {
        var result = new List<AddrRange>();
        var cursor = lo;
        var done = false;
        foreach (var r in Merge(allowed))
        {
            if (r.End < lo) continue;
            if (r.Start > hi) break;
            if (r.Start > cursor) result.Add(new AddrRange(v6, cursor, r.Start - 1));
            if (r.End >= hi) { done = true; break; }
            cursor = r.End + 1;
        }
        if (!done && cursor <= hi) result.Add(new AddrRange(v6, cursor, hi));
        return result;
    }

    /// <summary>Reads a firewall address list back in whatever form Windows reports it (ranges, CIDR, "/mask", single hosts) into merged ranges.</summary>
    public static List<AddrRange> ParseFirewallString(string? value)
    {
        var ranges = new List<AddrRange>();
        foreach (var token in (value ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (TryParseToken(token, out var r, out _)) ranges.Add(r);
        return Merge(ranges);
    }

    public static bool SameAddresses(string? a, string? b) => ParseFirewallString(a).SequenceEqual(ParseFirewallString(b));

    private static string Format(AddrRange r) =>
        r.Start == r.End ? Text(r.Start, r.V6) : $"{Text(r.Start, r.V6)}-{Text(r.End, r.V6)}";

    private static bool TryAddress(string s, out UInt128 value, out bool v6)
    {
        value = 0; v6 = false;
        if (!IPAddress.TryParse(s.Trim(), out var ip)) return false;
        var bytes = ip.GetAddressBytes();
        v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
        foreach (var b in bytes) value = (value << 8) | b;
        return true;
    }

    private static string Text(UInt128 value, bool v6)
    {
        var len = v6 ? 16 : 4;
        var bytes = new byte[len];
        for (var i = len - 1; i >= 0; i--) { bytes[i] = (byte)(value & 0xFF); value >>= 8; }
        return new IPAddress(bytes).ToString();
    }

    private static bool MaskToPrefix(IPAddress mask, out int prefix)
    {
        prefix = 0;
        var m = BitConverter.ToUInt32(mask.GetAddressBytes().Reverse().ToArray());
        var seenZero = false;
        for (var bit = 31; bit >= 0; bit--)
        {
            if ((m & (1u << bit)) != 0) { if (seenZero) return false; prefix++; }
            else seenZero = true;
        }
        return true;
    }
}

/// <summary>Result of the "internet access" state, for the UI.</summary>
public sealed record InternetStatus(bool Enabled, bool IsBlocked, DateTime? ExpiresAtUtc, TimeSpan? Remaining, bool UntilReboot, long? UserId = null);

/// <summary>Applies the "block internet" policy to the OS. Fail-secure callers treat any exception as "not in sync".</summary>
public interface INetworkBlocker
{
    /// <summary>Blocked: the rule exists, is enabled and covers exactly <paramref name="blockedAddresses"/>. Not blocked: no such rule.</summary>
    void Apply(bool blocked, string blockedAddresses);

    /// <summary>True when the OS already matches what <see cref="Apply"/> would set.</summary>
    bool IsInSync(bool blocked, string blockedAddresses);
}
