using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SAMP.Core;
using SAMP.Logging;
using SAMP.Usb;

namespace SAMP.Service;

/// <summary>
/// Feeds the network log. It listens to two Windows event logs: Security event 5157 ("the Filtering Platform blocked a connection",
/// which says what was blocked) and DNS Client event 3008 (which host name an address belongs to). Windows only writes 5157 when its
/// "Filtering Platform Connection" audit policy is on, so this worker switches that on, and the DNS log, while internet control is on.
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class NetworkLogWorker(NetBlockRecorder recorder, DnsNameCache names, InternetAccessManager internet, DeviceLog log, IClock clock,
    ILogger<NetworkLogWorker> logger) : BackgroundService
{
    private const string SecurityQuery = "*[System[(EventID=5157)]]";
    private const string DnsChannel = "Microsoft-Windows-DNS-Client/Operational";
    private const string DnsQuery = "*[System[(EventID=3008)]]";
    private const string FilteringPlatformConnection = "{0CCE9226-69AE-11D9-BED3-505054503030}";
    private static readonly TimeSpan CheckEvery = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan AuditEvery = TimeSpan.FromMinutes(10);   // re-applied in case a policy refresh switched it off
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        EventLogWatcher? security = null, dns = null;
        var lastAudit = DateTime.MinValue;
        try
        {
            // Looked at often and cheaply: the Admin can switch internet control on at any moment, and logging has to start then, not minutes later.
            using var timer = new PeriodicTimer(CheckEvery);
            do
            {
                if (!internet.IsEnabled) continue;
                var now = DateTime.UtcNow;
                string? auditResult = null;
                if (security == null || now - lastAudit >= AuditEvery)
                {
                    try { auditResult = EnableAuditing(); lastAudit = now; }
                    catch (Exception e) { Fail("netlog.audit", e); }
                }
                var started = new List<string>();
                if (security == null)
                    try { security = Start(new EventLogQuery("Security", PathType.LogName, SecurityQuery), OnBlocked); started.Add("security"); }
                    catch (Exception e) { Fail("netlog.security", e); }
                if (dns == null)
                    try { dns = Start(new EventLogQuery(DnsChannel, PathType.LogName, DnsQuery), OnDnsAnswer); started.Add("dns"); }
                    catch (Exception e) { Fail("netlog.dns", e); }
                // One line in the device log so an Admin can see what Windows said (auditpol result) when the Network Log stays empty.
                if (started.Count > 0)
                    try { log.Append("netlog.started", new { listeners = started, audit = auditResult ?? "not changed" }); } catch { /* ignore */ }
            }
            while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) { /* shutting down */ }
        finally
        {
            if (security != null) security.Enabled = false;
            if (dns != null) dns.Enabled = false;
            security?.Dispose();
            dns?.Dispose();
        }
    }

    private void Fail(string step, Exception e)
    {
        logger.LogError(e, "Network log step {Step} failed", step);
        try { log.Append("service.error", new { step, error = e.GetType().Name, message = e.Message }); } catch { /* ignore */ }
    }

    private static EventLogWatcher Start(EventLogQuery query, EventHandler<EventRecordWrittenEventArgs> handler)
    {
        var w = new EventLogWatcher(query);   // only events written from now on: history is never replayed
        w.EventRecordWritten += handler;
        w.Enabled = true;
        return w;
    }

    /// <summary>Turns on "Filtering Platform Connection" failure auditing and the DNS log. Returns what auditpol answered.</summary>
    private static string EnableAuditing()
    {
        // Language-independent: the sub-category is addressed by its GUID.
        using var p = Process.Start(new ProcessStartInfo("auditpol.exe", $"/set /subcategory:\"{FilteringPlatformConnection}\" /failure:enable")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true })!;
        var text = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(15000);
        var result = $"exit {p.ExitCode}: {text.Trim()}";

        using var cfg = new EventLogConfiguration(DnsChannel);
        if (!cfg.IsEnabled) { cfg.IsEnabled = true; cfg.SaveChanges(); }
        return result;
    }

    private void OnBlocked(object? sender, EventRecordWrittenEventArgs e)
    {
        try
        {
            if (e.EventRecord is not { } rec) return;
            using (rec)
            {
                var d = Fields(rec);
                // Outbound only (%%14593); inbound blocks are not what the internet rule is about.
                if (d.TryGetValue("Direction", out var dir) && dir != "%%14593") return;
                if (!d.TryGetValue("DestAddress", out var ip) || !d.TryGetValue("DestPort", out var portText) || !int.TryParse(portText, out var port)) return;
                d.TryGetValue("Application", out var app);
                _ = int.TryParse(d.GetValueOrDefault("ProcessID"), out var pid);
                recorder.Record(new NetAttempt(clock.UtcNow, pid, DevicePaths.ToDosPath(app ?? ""), Clean(ip), port, ProtocolName(d.GetValueOrDefault("Protocol"))));
            }
        }
        catch (Exception ex) { logger.LogWarning(ex, "A blocked-connection event could not be recorded"); }
    }

    private void OnDnsAnswer(object? sender, EventRecordWrittenEventArgs e)
    {
        try
        {
            if (e.EventRecord is not { } rec) return;
            using (rec)
            {
                var d = Fields(rec);
                if (!d.TryGetValue("QueryName", out var name) || !d.TryGetValue("QueryResults", out var results)) return;
                var ips = results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(Clean).Where(t => IPAddress.TryParse(t, out _));
                names.Add(name, ips, clock.UtcNow);
            }
        }
        catch (Exception ex) { logger.LogWarning(ex, "A DNS answer could not be read"); }
    }

    private static Dictionary<string, string> Fields(EventRecord rec)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var x in XDocument.Parse(rec.ToXml()).Descendants(Ns + "Data"))
            if (x.Attribute("Name")?.Value is { } n) d[n] = x.Value;
        return d;
    }

    private static string Clean(string s) => s.Trim().Replace("::ffff:", "", StringComparison.OrdinalIgnoreCase);

    private static string ProtocolName(string? p) => p switch { "6" => "TCP", "17" => "UDP", "1" => "ICMP", "58" => "ICMPv6", null or "" => "", _ => "IP " + p };
}

/// <summary>Windows reports the program as <c>\device\harddiskvolume3\...</c>; this turns it into <c>C:\...</c>.</summary>
internal static class DevicePaths
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string deviceName, StringBuilder target, int max);

    public static string ToDosPath(string devicePath)
    {
        if (string.IsNullOrEmpty(devicePath) || !devicePath.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase) || !OperatingSystem.IsWindows())
            return devicePath;
        foreach (var (device, drive) in Map())
            if (devicePath.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase)) return drive + devicePath[device.Length..];
        return devicePath;
    }

    private static Dictionary<string, string> Map()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            var letter = drive.Name[..2];
            var sb = new StringBuilder(512);
            if (QueryDosDevice(letter, sb, sb.Capacity) != 0) map[sb.ToString()] = letter;
        }
        return map;   // drives can change (a USB disk, a VHD): read them fresh each time, the call is cheap
    }
}

