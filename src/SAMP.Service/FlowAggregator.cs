using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SAMP.Service;

/// <summary>The addresses that belong to this PC, refreshed now and then (a laptop changes network all the time).</summary>
public sealed class LocalAddresses
{
    private static readonly TimeSpan RefreshEvery = TimeSpan.FromSeconds(30);
    private HashSet<IPAddress> _set = new();
    private DateTime _loaded = DateTime.MinValue;
    private readonly object _lock = new();

    public bool IsLocal(IPAddress ip)
    {
        lock (_lock)
        {
            if (DateTime.UtcNow - _loaded > RefreshEvery) Reload();
            return _set.Contains(ip);
        }
    }

    private void Reload()
    {
        var set = new HashSet<IPAddress>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                foreach (var u in nic.GetIPProperties().UnicastAddresses)
                    set.Add(u.Address);
        }
        catch (NetworkInformationException) { /* keep the previous list */ return; }
        _set = set;
        _loaded = DateTime.UtcNow;
    }
}

/// <summary>Who owns a local port right now: the program behind a connection. Unknown when the connection is already gone.</summary>
public interface IProcessResolver
{
    /// <returns>Process id and the full path of its program; (0, "") when unknown.</returns>
    (int Pid, string Path) Resolve(byte protocol, int localPort);
}

/// <summary>One minute of traffic between this PC and one address: summed, never per packet.</summary>
public sealed class FlowRecord
{
    public byte Protocol { get; init; }
    public string Direction { get; init; } = "Out";
    public IPAddress Remote { get; init; } = IPAddress.None;
    public int Port { get; init; }
    public int Pid { get; init; }
    public string Path { get; init; } = "";
    public long BytesOut { get; set; }
    public long BytesIn { get; set; }
    public long Packets { get; set; }
    public int Connections => _localPorts.Count;
    internal readonly HashSet<int> _localPorts = new();
    /// <summary>Counts one more connection (a local port) in this flow.</summary>
    public void NoteLocalPort(int port) { if (_localPorts.Count < 4096) _localPorts.Add(port); }
}

/// <summary>
/// Adds packets up into flows. A flow is the traffic of one program with one remote address and service port, in one direction of
/// origin (we connected out, or someone connected in). Ephemeral ports are not part of the key, so a browser opening 200 connections
/// to one server is one row with "200 connections", and memory stays small whatever the traffic.
/// </summary>
public sealed class FlowAggregator(Func<IPAddress, bool> isLocal, IProcessResolver resolver, int maxFlows = 20000)
{
    private readonly Dictionary<string, FlowRecord> _flows = new();
    private readonly object _lock = new();
    private long _overflow;

    /// <summary>Packets that could not be counted because the flow table was full.</summary>
    public long Overflow { get { lock (_lock) return _overflow; } }

    public void Add(ParsedPacket p)
    {
        // Broadcasts, multicast and the unspecified address are chatter between neighbours, not conversations with a host.
        if (IsNoise(p.Destination) || IsNoise(p.Source)) return;
        var srcLocal = isLocal(p.Source);
        var dstLocal = isLocal(p.Destination);
        if (srcLocal && dstLocal) return;                   // this PC talking to itself

        // Which side is "us": the local address if there is one; on a bridge (neither is local) the sender.
        var fromUs = srcLocal || !dstLocal;
        var remote = fromUs ? p.Destination : p.Source;
        var localPort = fromUs ? p.SourcePort : p.DestinationPort;
        var remotePort = fromUs ? p.DestinationPort : p.SourcePort;
        // Who started the conversation is judged by the ports, so both directions of one conversation land in the same flow: the
        // side with the higher (ephemeral) port is the client. Without ports (ICMP) the first packet's direction is used.
        var weConnected = remotePort == 0 && localPort == 0 ? fromUs : localPort >= remotePort;
        var port = weConnected ? remotePort : localPort;   // the port that names the service
        var direction = weConnected ? "Out" : "In";

        var (pid, path) = localPort > 0 ? resolver.Resolve(p.Protocol, localPort) : (0, "");
        var key = $"{p.Protocol}|{direction}|{remote}|{port}|{pid}";
        lock (_lock)
        {
            if (!_flows.TryGetValue(key, out var f))
            {
                if (_flows.Count >= maxFlows) { _overflow++; return; }
                f = new FlowRecord { Protocol = p.Protocol, Direction = direction, Remote = remote, Port = port, Pid = pid, Path = path };
                _flows[key] = f;
            }
            if (fromUs) f.BytesOut += p.IpLength; else f.BytesIn += p.IpLength;
            f.Packets++;
            if (localPort > 0 && f._localPorts.Count < 4096) f._localPorts.Add(localPort);
        }
    }

    /// <summary>Hands over everything counted so far and starts again.</summary>
    public List<FlowRecord> Drain()
    {
        lock (_lock)
        {
            var list = _flows.Values.ToList();
            _flows.Clear();
            return MergeUnknown(list);
        }
    }

    /// <summary>
    /// A packet whose program could not be found (the connection had not shown up in Windows' table yet) is counted on its own at first.
    /// When exactly one program talked to the same address and port in that minute, those packets belong to it.
    /// </summary>
    public static List<FlowRecord> MergeUnknown(List<FlowRecord> flows)
    {
        var result = new List<FlowRecord>();
        foreach (var g in flows.GroupBy(f => (f.Protocol, f.Direction, f.Remote, f.Port)))
        {
            var known = g.Where(f => f.Pid != 0).ToList();
            var unknown = g.Where(f => f.Pid == 0).ToList();
            if (known.Count == 1 && unknown.Count > 0)
            {
                foreach (var u in unknown)
                {
                    known[0].BytesOut += u.BytesOut; known[0].BytesIn += u.BytesIn; known[0].Packets += u.Packets;
                    foreach (var port in u._localPorts) known[0]._localPorts.Add(port);
                }
                result.AddRange(known);
            }
            else result.AddRange(g);
        }
        return result;
    }

    private static bool IsNoise(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] >= 224 || (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0);   // multicast, broadcast and reserved, "0.0.0.0"
        }
        return ip.IsIPv6Multicast || IPAddress.IPv6Any.Equals(ip);
    }
}
