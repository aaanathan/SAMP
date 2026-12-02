using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SAMP.Core;
using SAMP.Logging;
using SharpPcap;

namespace SAMP.Service;

/// <summary>What the packet capture is doing, for the Network Log page. Updated by the capture worker, read by the API.</summary>
public sealed class CaptureStatus
{
    private readonly object _lock = new();
    private string _state = "starting";
    private string _detail = "";
    private int _adapters;
    private long _dropped;
    private DateTime? _lastFlushUtc;

    /// <summary>"starting", "running", "npcap-missing" or "error".</summary>
    public (string State, string Detail, int Adapters, long Dropped, DateTime? LastFlushUtc) Snapshot()
    {
        lock (_lock) return (_state, _detail, _adapters, _dropped, _lastFlushUtc);
    }

    public void Set(string state, string detail, int adapters, long dropped)
    {
        lock (_lock) { _state = state; _detail = detail; _adapters = adapters; _dropped = dropped; }
    }

    public void Flushed(DateTime utc) { lock (_lock) _lastFlushUtc = utc; }
}

/// <summary>
/// Records every conversation between this PC and other hosts, all the time. It listens on each network adapter through Npcap,
/// reading only the first 96 bytes of each packet (the headers, so no payload ever reaches SAMP), adds the packets up into flows
/// and writes them to the log once a minute. Without Npcap it does nothing but check again every minute, so installing Npcap
/// later switches it on without reinstalling SAMP.
/// </summary>
public sealed class PacketCaptureWorker(FlowAggregator flows, NetFlowRecorder recorder, CaptureStatus status, DeviceLog log, IClock clock,
    ILogger<PacketCaptureWorker> logger) : BackgroundService
{
    private const int SnapLength = 96;               // headers only
    private const string Filter = "ip or ip6";
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan FlushEvery = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan AdapterScanEvery = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, ICaptureDevice> _open = new();

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        var lastFlush = DateTime.UtcNow;
        var lastScan = DateTime.MinValue;
        var npcapMissing = false;
        try
        {
            using var timer = new PeriodicTimer(Tick);
            do
            {
                var now = DateTime.UtcNow;
                if (now - lastScan >= AdapterScanEvery)
                {
                    lastScan = now;
                    try { npcapMissing = !Scan(); }
                    catch (Exception e) when (e is DllNotFoundException or BadImageFormatException or TypeInitializationException or EntryPointNotFoundException)
                    {
                        npcapMissing = true;
                    }
                    catch (Exception e)
                    {
                        logger.LogError(e, "Packet capture could not scan the network adapters");
                        status.Set("error", e.Message, _open.Count, Dropped());
                    }
                    if (npcapMissing) status.Set("npcap-missing", "Npcap is not installed, so network traffic cannot be recorded.", 0, 0);
                }

                if (now - lastFlush >= FlushEvery)
                {
                    lastFlush = now;
                    Flush();
                }
            }
            while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) { /* shutting down */ }
        finally
        {
            foreach (var d in _open.Values) Stop(d);
            _open.Clear();
            try { Flush(); } catch { /* shutting down */ }
        }
    }

    /// <summary>Opens adapters that appeared and closes the ones that went. Returns false when Npcap is not there.</summary>
    private bool Scan()
    {
        var devices = CaptureDeviceList.New();   // a fresh list: adapters come and go
        var live = new HashSet<string>();
        foreach (var d in devices)
        {
            if (IsLoopback(d) || !IsInUse(d)) continue;
            live.Add(d.Name);
            if (_open.ContainsKey(d.Name)) continue;
            try
            {
                d.Open(new DeviceConfiguration { Mode = DeviceModes.None, ReadTimeout = 1000, Snaplen = SnapLength });
                d.Filter = Filter;
                d.OnPacketArrival += OnPacket;
                d.StartCapture();
                _open[d.Name] = d;
                Note("added", d);
            }
            catch (Exception e)
            {
                // an adapter that is down or cannot be opened is retried at the next scan
                logger.LogDebug(e, "Adapter {Name} could not be opened", d.Name);
                try { d.Close(); } catch { /* ignore */ }
            }
        }
        foreach (var gone in _open.Keys.Where(k => !live.Contains(k)).ToList())
        {
            Note("removed", _open[gone]);
            Stop(_open[gone]);
            _open.Remove(gone);
        }
        status.Set(_open.Count > 0 ? "running" : "error", _open.Count > 0 ? $"Recording on {_open.Count} adapter(s)." : "No network adapter could be opened for capture.", _open.Count, Dropped());
        return true;
    }

    private void OnPacket(object sender, PacketCapture e)
    {
        try
        {
            if (PacketParser.TryParse((int)e.Device.LinkType, e.Data, out var p)) flows.Add(p);
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
        {
            // a damaged or odd frame is simply not counted
        }
    }

    private void Flush()
    {
        var drained = flows.Drain();
        var overflow = flows.Overflow;
        var rows = recorder.Write(drained, overflow);
        status.Flushed(clock.UtcNow);
        var s = status.Snapshot();
        status.Set(s.State, s.Detail, _open.Count, Dropped());
        if (rows > 0) logger.LogDebug("Network log: {Rows} flow rows written", rows);
    }

    private long Dropped()
    {
        long total = 0;
        foreach (var d in _open.Values)
        {
            try { total += d.Statistics.DroppedPackets; } catch { /* statistics are best effort */ }
        }
        return total;
    }

    private static void Stop(ICaptureDevice d)
    {
        try { d.OnPacketArrival -= null; d.StopCapture(); } catch { /* ignore */ }
        try { d.Close(); } catch { /* ignore */ }
    }

    /// <summary>
    /// Only adapters that are up and have a real address. Idle ones (WAN miniports, Wi-Fi Direct) carry nothing, and virtual switches
    /// that repeat what the physical adapter already saw would count the same traffic twice.
    /// </summary>
    private static bool IsInUse(ICaptureDevice d)
    {
        var open = d.Name.IndexOf('{');
        var close = d.Name.IndexOf('}');
        if (open < 0 || close < open) return false;
        var id = d.Name[open..(close + 1)];
        try
        {
            var nic = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Id, id, StringComparison.OrdinalIgnoreCase));
            if (nic is null || nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) return false;
            if (nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Loopback or System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) return false;
            return nic.GetIPProperties().UnicastAddresses.Any(u => !u.Address.IsIPv6LinkLocal && !u.Address.ToString().StartsWith("169.254."));
        }
        catch (System.Net.NetworkInformation.NetworkInformationException) { return false; }
    }

    private static bool IsLoopback(ICaptureDevice d) =>
        (d.Description ?? "").Contains("loopback", StringComparison.OrdinalIgnoreCase) || d.Name.Contains("Loopback", StringComparison.OrdinalIgnoreCase);

    private void Note(string what, ICaptureDevice d)
    {
        try { log.Append("netcapture.adapter", new { change = what, name = d.Description ?? d.Name }); } catch { /* ignore */ }
    }
}
