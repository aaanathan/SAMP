using System.Runtime.InteropServices;
using System.Text;

namespace SAMP.Service;

/// <summary>
/// Finds the program behind a local port from Windows' TCP and UDP tables. The tables are re-read at most once a second, and only
/// when a port is not known yet, so a busy PC does not pay for it on every packet.
/// </summary>
public sealed class WindowsProcessResolver : IProcessResolver
{
    private static readonly TimeSpan MinRefresh = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan PathTtl = TimeSpan.FromMinutes(5);
    private Dictionary<(byte, int), int> _ports = new();
    private DateTime _read = DateTime.MinValue;
    private readonly Dictionary<int, (string Path, DateTime At)> _paths = new();
    private readonly object _lock = new();

    public (int Pid, string Path) Resolve(byte protocol, int localPort)
    {
        if (!OperatingSystem.IsWindows()) return (0, "");
        var proto = protocol == PacketParser.Udp ? PacketParser.Udp : PacketParser.Tcp;
        lock (_lock)
        {
            if (!_ports.TryGetValue((proto, localPort), out var pid))
            {
                var now = DateTime.UtcNow;
                if (now - _read < MinRefresh) return (0, "");
                _read = now;
                _ports = ReadTables();
                if (!_ports.TryGetValue((proto, localPort), out pid)) return (0, "");
            }
            return (pid, PathOf(pid));
        }
    }

    private string PathOf(int pid)
    {
        if (pid == 0) return "";
        if (pid == 4) return "System";
        var now = DateTime.UtcNow;
        if (_paths.TryGetValue(pid, out var c) && now - c.At < PathTtl) return c.Path;
        var path = QueryPath(pid);
        if (_paths.Count > 2000) _paths.Clear();
        _paths[pid] = (path, now);
        return path;
    }

    // ---- Windows API ---------------------------------------------------------------------------------------

    private const int AfInet = 2, AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5, UdpTableOwnerPid = 1;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder text, ref int size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    private static Dictionary<(byte, int), int> ReadTables()
    {
        var map = new Dictionary<(byte, int), int>();
        Read(map, tcp: true, AfInet, rowSize: 24, portAt: 8, pidAt: 20);
        Read(map, tcp: true, AfInet6, rowSize: 56, portAt: 20, pidAt: 52);
        Read(map, tcp: false, AfInet, rowSize: 12, portAt: 4, pidAt: 8);
        Read(map, tcp: false, AfInet6, rowSize: 28, portAt: 20, pidAt: 24);
        return map;
    }

    private static void Read(Dictionary<(byte, int), int> map, bool tcp, int af, int rowSize, int portAt, int pidAt)
    {
        var size = 0;
        _ = tcp ? GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TcpTableOwnerPidAll, 0)
                : GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UdpTableOwnerPid, 0);
        if (size <= 0) return;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var rc = tcp ? GetExtendedTcpTable(buffer, ref size, false, af, TcpTableOwnerPidAll, 0)
                         : GetExtendedUdpTable(buffer, ref size, false, af, UdpTableOwnerPid, 0);
            if (rc != 0) return;
            var count = Marshal.ReadInt32(buffer);
            for (var i = 0; i < count; i++)
            {
                var row = buffer + 4 + i * rowSize;
                var raw = Marshal.ReadInt32(row, portAt);
                var port = ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);    // stored in network byte order
                var pid = Marshal.ReadInt32(row, pidAt);
                map.TryAdd((tcp ? PacketParser.Tcp : PacketParser.Udp, port), pid);
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static string QueryPath(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return "";
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : "";
        }
        finally { CloseHandle(h); }
    }
}
