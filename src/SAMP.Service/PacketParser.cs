using System.Net;

namespace SAMP.Service;

/// <summary>The few header fields the network log keeps from a packet: who talked to whom, over what, and how big. Never any payload.</summary>
public readonly record struct ParsedPacket(IPAddress Source, IPAddress Destination, byte Protocol, int SourcePort, int DestinationPort, int IpLength);

/// <summary>
/// Reads the Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP headers of a captured frame. It looks only at the first bytes of the frame (the
/// capture is limited to the headers anyway) and copies nothing but addresses, ports and the length.
/// </summary>
public static class PacketParser
{
    public const int LinkEthernet = 1;
    public const int LinkRawIp = 101;
    public const int LinkRawIpLegacy = 12;   // what Windows reports for some mobile-broadband adapters
    public const byte Icmp = 1, Tcp = 6, Udp = 17, IcmpV6 = 58;

    public static bool TryParse(int linkType, ReadOnlySpan<byte> frame, out ParsedPacket packet)
    {
        packet = default;
        ReadOnlySpan<byte> ip;
        int etherType;
        switch (linkType)
        {
            case LinkEthernet:
            {
                if (frame.Length < 14) return false;
                var offset = 12;
                etherType = (frame[offset] << 8) | frame[offset + 1];
                offset += 2;
                // VLAN tags (802.1Q / 802.1ad) sit in front of the real type.
                while ((etherType == 0x8100 || etherType == 0x88A8) && frame.Length >= offset + 4)
                {
                    etherType = (frame[offset + 2] << 8) | frame[offset + 3];
                    offset += 4;
                }
                if (frame.Length <= offset) return false;
                ip = frame[offset..];
                break;
            }
            case LinkRawIp:
            case LinkRawIpLegacy:
                if (frame.Length < 1) return false;
                ip = frame;
                etherType = (ip[0] >> 4) == 6 ? 0x86DD : 0x0800;
                break;
            default:
                return false;   // loopback, Wi-Fi monitor mode and other link types are not part of this log
        }

        return etherType switch
        {
            0x0800 => TryIPv4(ip, out packet),
            0x86DD => TryIPv6(ip, out packet),
            _ => false,
        };
    }

    private static bool TryIPv4(ReadOnlySpan<byte> d, out ParsedPacket p)
    {
        p = default;
        if (d.Length < 20 || (d[0] >> 4) != 4) return false;
        var ihl = (d[0] & 0x0F) * 4;
        if (ihl < 20 || d.Length < ihl) return false;
        var total = (d[2] << 8) | d[3];
        var proto = d[9];
        var fragmentOffset = ((d[6] & 0x1F) << 8) | d[7];
        var src = new IPAddress(d.Slice(12, 4));
        var dst = new IPAddress(d.Slice(16, 4));
        var (sp, dp) = fragmentOffset == 0 ? Ports(proto, d[ihl..]) : (0, 0);   // later fragments carry no port numbers
        p = new ParsedPacket(src, dst, proto, sp, dp, total);
        return true;
    }

    private static bool TryIPv6(ReadOnlySpan<byte> d, out ParsedPacket p)
    {
        p = default;
        if (d.Length < 40 || (d[0] >> 4) != 6) return false;
        var payload = (d[4] << 8) | d[5];
        var next = d[6];
        var offset = 40;
        // Skip the common extension headers (hop-by-hop, routing, destination options) to reach the transport header.
        for (var i = 0; i < 4 && (next == 0 || next == 43 || next == 60) && d.Length >= offset + 8; i++)
        {
            var len = (d[offset + 1] + 1) * 8;
            next = d[offset];
            offset += len;
        }
        var src = new IPAddress(d.Slice(8, 16));
        var dst = new IPAddress(d.Slice(24, 16));
        var (sp, dp) = d.Length > offset ? Ports(next, d[offset..]) : (0, 0);
        p = new ParsedPacket(src, dst, next, sp, dp, payload + 40);
        return true;
    }

    private static (int, int) Ports(byte proto, ReadOnlySpan<byte> t) =>
        (proto == Tcp || proto == Udp) && t.Length >= 4 ? ((t[0] << 8) | t[1], (t[2] << 8) | t[3]) : (0, 0);
}
