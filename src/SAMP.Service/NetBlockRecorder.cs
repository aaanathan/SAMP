using System.Net;
using System.Net.Sockets;
using SAMP.Core;
using SAMP.Logging;

namespace SAMP.Service;

/// <summary>One outbound connection that Windows blocked (event 5157 of the Filtering Platform).</summary>
public sealed record NetAttempt(DateTime TimestampUtc, int ProcessId, string Application, string RemoteIp, int RemotePort, string Protocol);

/// <summary>Remembers which host name an address belongs to, from the DNS lookups Windows has just answered. Small and short-lived on purpose.</summary>
public sealed class DnsNameCache(int capacity = 4096, TimeSpan? ttl = null)
{
    private readonly TimeSpan _ttl = ttl ?? TimeSpan.FromHours(1);
    private readonly Dictionary<string, (string Name, DateTime At)> _map = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public void Add(string name, IEnumerable<string> addresses, DateTime nowUtc)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        lock (_lock)
        {
            foreach (var a in addresses)
            {
                if (string.IsNullOrWhiteSpace(a)) continue;
                if (_map.Count >= capacity && !_map.ContainsKey(a)) Evict(nowUtc);
                _map[a.Trim()] = (name.Trim().TrimEnd('.'), nowUtc);
            }
        }
    }

    public string? Lookup(string address, DateTime nowUtc)
    {
        lock (_lock)
            return _map.TryGetValue(address, out var e) && nowUtc - e.At <= _ttl ? e.Name : null;
    }

    private void Evict(DateTime nowUtc)
    {
        foreach (var k in _map.Where(p => nowUtc - p.Value.At > _ttl).Select(p => p.Key).ToList()) _map.Remove(k);
        if (_map.Count < capacity) return;
        foreach (var k in _map.OrderBy(p => p.Value.At).Take(Math.Max(1, capacity / 4)).Select(p => p.Key).ToList()) _map.Remove(k);
    }
}

/// <summary>
/// Turns blocked-connection events into <c>net.blocked</c> rows of the tamper-evident device log. Only traffic the SAMP internet
/// rule is responsible for is kept: the internet control is on and blocking, the destination is public (not an allowed network),
/// and, unless the Admin asked for it, the connection was not made by Windows itself. Repeats of the same connection within a
/// minute are folded into one row with a count, and a burst is capped, so the log cannot be flooded.
/// </summary>
public sealed class NetBlockRecorder
{
    public const string EventType = "net.blocked";
    public static readonly TimeSpan FoldWindow = TimeSpan.FromSeconds(60);
    public const int MaxRowsPerMinute = 200;

    private readonly DeviceLog _log;
    private readonly ISettingsStore _settings;
    private readonly IClock _clock;
    private readonly DnsNameCache _names;
    private readonly Func<bool> _isBlocking;
    private readonly Func<string> _allowedNetworks;
    private readonly string _windowsDir;
    private readonly Dictionary<string, (DateTime LastLogged, int Pending)> _seen = new();
    private DateTime _minuteStart = DateTime.MinValue;
    private int _minuteRows;
    private int _skipped;
    private readonly object _lock = new();

    public NetBlockRecorder(DeviceLog log, ISettingsStore settings, IClock clock, DnsNameCache names, Func<bool> isBlocking,
        Func<string> allowedNetworks, string? windowsDir = null)
    {
        _log = log; _settings = settings; _clock = clock; _names = names; _isBlocking = isBlocking; _allowedNetworks = allowedNetworks;
        _windowsDir = (windowsDir ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)).TrimEnd('\\') + "\\";
    }

    /// <summary>True when the Admin wants Windows' own background connections recorded too (default: hidden).</summary>
    public bool IncludeWindowsTraffic => _settings.Get(SettingKeys.NetLogWindowsTraffic) == "1";

    /// <summary>True when something was written to the log.</summary>
    public bool Record(NetAttempt a)
    {
        if (!_isBlocking()) return false;
        if (!IPAddress.TryParse(a.RemoteIp, out var ip) || !IsPublic(ip)) return false;
        var windows = IsWindowsOwn(a.Application);
        if (windows && !IncludeWindowsTraffic) return false;

        var now = _clock.UtcNow;
        var key = $"{a.Application}|{a.RemoteIp}|{a.RemotePort}|{a.Protocol}".ToLowerInvariant();
        lock (_lock)
        {
            if (_seen.TryGetValue(key, out var s) && now - s.LastLogged < FoldWindow)
            {
                _seen[key] = (s.LastLogged, s.Pending + 1);   // folded into the next row for this connection
                return false;
            }
            var pending = _seen.TryGetValue(key, out var old) ? old.Pending : 0;
            if (now - _minuteStart >= TimeSpan.FromMinutes(1)) { _minuteStart = now; _minuteRows = 0; }
            if (_minuteRows >= MaxRowsPerMinute) { _skipped++; return false; }
            _minuteRows++;
            if (_seen.Count > 5000) Prune(now);
            _seen[key] = (now, 0);

            var skipped = _skipped;
            _skipped = 0;
            var path = a.Application;
            var payload = new Dictionary<string, object?>
            {
                ["process"] = ProcessName(path),
                ["path"] = path,
                ["pid"] = a.ProcessId,
                ["remoteIp"] = a.RemoteIp,
                ["remotePort"] = a.RemotePort,
                ["protocol"] = a.Protocol,
                ["hostname"] = _names.Lookup(a.RemoteIp, now) ?? "",
                ["count"] = 1 + pending,
                ["windows"] = windows,
            };
            if (skipped > 0) payload["skippedEarlier"] = skipped;
            _log.Append(EventType, payload);
            return true;
        }
    }

    /// <summary>Not an allowed network: the connection is one the SAMP rule blocks (public addresses only).</summary>
    public bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
        UInt128 value = 0;
        foreach (var b in ip.GetAddressBytes()) value = (value << 8) | b;
        var allowed = NetworkRanges.Parse(_allowedNetworks()).Ranges.Concat(NetworkRanges.Parse(string.Join('\n', NetworkRanges.BuiltInAllowed)).Ranges);
        if (allowed.Any(r => r.V6 == v6 && value >= r.Start && value <= r.End)) return false;
        // IPv6 is only "the internet" in the global-unicast space (2000::/3); loopback, link-local, unique-local and multicast are left alone.
        return !v6 || (ip.GetAddressBytes()[0] & 0xE0) == 0x20;
    }

    /// <summary>Connections made by the operating system itself (services under the Windows folder, and the kernel).</summary>
    public bool IsWindowsOwn(string application) =>
        string.Equals(application, "System", StringComparison.OrdinalIgnoreCase)
        || application.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase);

    private static string ProcessName(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "(unknown)";
        var i = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        return i >= 0 && i < path.Length - 1 ? path[(i + 1)..] : path;
    }

    private void Prune(DateTime now)
    {
        foreach (var k in _seen.Where(p => now - p.Value.LastLogged > FoldWindow).Select(p => p.Key).ToList()) _seen.Remove(k);
    }
}
