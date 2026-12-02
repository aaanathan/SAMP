using SAMP.Logging;

namespace SAMP.Service;

/// <summary>
/// Writes a minute of flows to the tamper-evident device log as <c>net.flow</c> rows. Programs that belong to Windows are left out
/// unless the Admin turned that on in Policy (the same setting as for blocked connections). A burst is cut at
/// <see cref="MaxRowsPerFlush"/> rows; the biggest flows are kept and the rest is added up into one "other" row.
/// </summary>
public sealed class NetFlowRecorder(DeviceLog log, NetBlockRecorder rules, DnsNameCache names, Func<DateTime> now)
{
    public const string EventType = "net.flow";
    public const int MaxRowsPerFlush = 500;

    /// <returns>The number of rows written.</returns>
    public int Write(IReadOnlyList<FlowRecord> flows, long overflow = 0)
    {
        var at = now();
        var kept = new List<(FlowRecord Flow, bool Windows)>();
        foreach (var f in flows)
        {
            var windows = f.Path.Length > 0 && rules.IsWindowsOwn(f.Path);
            if (windows && !rules.IncludeWindowsTraffic) continue;
            kept.Add((f, windows));
        }
        var ordered = kept.OrderByDescending(k => k.Flow.BytesOut + k.Flow.BytesIn).ToList();

        var written = 0;
        foreach (var (f, windows) in ordered.Take(MaxRowsPerFlush))
        {
            log.Append(EventType, new Dictionary<string, object?>
            {
                ["process"] = ProcessName(f.Path),
                ["path"] = f.Path,
                ["pid"] = f.Pid,
                ["remoteIp"] = f.Remote.ToString(),
                ["remotePort"] = f.Port,
                ["protocol"] = ProtocolName(f.Protocol),
                ["direction"] = f.Direction,
                ["bytesOut"] = f.BytesOut,
                ["bytesIn"] = f.BytesIn,
                ["packets"] = f.Packets,
                ["count"] = Math.Max(1, f.Connections),
                ["hostname"] = names.Lookup(f.Remote.ToString(), at) ?? "",
                ["windows"] = windows,
            });
            written++;
        }

        var rest = ordered.Skip(MaxRowsPerFlush).Select(k => k.Flow).ToList();
        if (rest.Count > 0 || overflow > 0)
        {
            log.Append(EventType, new Dictionary<string, object?>
            {
                ["process"] = "(other flows)",
                ["path"] = "",
                ["pid"] = 0,
                ["remoteIp"] = "",
                ["remotePort"] = 0,
                ["protocol"] = "",
                ["direction"] = "",
                ["bytesOut"] = rest.Sum(r => r.BytesOut),
                ["bytesIn"] = rest.Sum(r => r.BytesIn),
                ["packets"] = rest.Sum(r => r.Packets),
                ["count"] = rest.Count,
                ["hostname"] = "",
                ["windows"] = false,
                ["skippedEarlier"] = (int)Math.Min(int.MaxValue, overflow),
            });
            written++;
        }
        return written;
    }

    public static string ProtocolName(byte p) => p switch
    {
        PacketParser.Tcp => "TCP",
        PacketParser.Udp => "UDP",
        PacketParser.Icmp => "ICMP",
        PacketParser.IcmpV6 => "ICMPv6",
        _ => "IP " + p,
    };

    private static string ProcessName(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "(unknown)";
        var i = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        return i >= 0 && i < path.Length - 1 ? path[(i + 1)..] : path;
    }
}
