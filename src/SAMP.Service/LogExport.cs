using System.Globalization;
using System.Text;
using System.Text.Json;
using SAMP.Core;
using SAMP.Logging;

namespace SAMP.Service;

public sealed record LogExportOptions(DateTime? FromUtc, DateTime? ToUtc, bool IncludeHeartbeats);

/// <summary>One page of exported text. <see cref="Next"/> is where to continue; <see cref="Skipped"/> counts heartbeat records left out.</summary>
public sealed record LogExportPage(string Text, long Next, int Count, int Skipped, bool Done);

/// <summary>
/// Turns the encrypted audit log and the encrypted daily device-log files into plain, readable text, a page at a time, for an Admin to save.
/// The service only produces the text; the app writes the file as the signed-in user, so the service never writes to a path an Admin chose.
/// An export needs the Admin's password (<see cref="Begin"/>), and the permission it grants is tied to that one session and lasts 15 minutes.
/// </summary>
public sealed class LogExportService(IAuditLog audit, DeviceLog deviceLog, IClock clock, ISettingsStore settings, Func<long, string?> userName, string machineName)
{
    public const int PageRecords = 500;
    public const int PageChars = 90_000;           // well below the 256 KB limit of one pipe message
    public static readonly TimeSpan GrantLifetime = TimeSpan.FromMinutes(15);

    private sealed record Grant(long UserId, string Who, LogExportOptions Options, DateTime ExpiresUtc);

    private readonly Dictionary<string, Grant> _grants = new();
    private readonly object _lock = new();

    // ---- the three steps -------------------------------------------------------------------------

    /// <summary>Checks both logs' integrity, records that an export started, grants this session permission, and returns the file header.</summary>
    public string Begin(string sessionToken, long userId, string who, LogExportOptions options)
    {
        var now = clock.UtcNow;
        var auditCheck = audit.Verify();
        var deviceCheck = deviceLog.Verify();
        lock (_lock)
        {
            foreach (var expired in _grants.Where(g => g.Value.ExpiresUtc <= now).Select(g => g.Key).ToList()) _grants.Remove(expired);
            _grants[sessionToken] = new Grant(userId, who, options, now + GrantLifetime);
        }
        audit.Append(userId, "logs.export_started",
            $"{RangeText(options)}; heartbeats {(options.IncludeHeartbeats ? "included" : "left out")} - by {who}");

        var zone = Zone();
        var sb = new StringBuilder();
        sb.AppendLine("SAMP - StandAlone Machine Protector");
        sb.AppendLine("LOG EXPORT (decrypted, plain text)");
        sb.AppendLine(new string('=', 100));
        sb.AppendLine($"Exported on      : {Stamp(now, zone)}");
        sb.AppendLine($"Exported by      : {Flat(who)}");
        sb.AppendLine($"Computer         : {Flat(machineName)}");
        sb.AppendLine($"Times are shown in: {Flat(zone.DisplayName)} (the offset is on every line; the logs themselves store UTC)");
        sb.AppendLine($"Period           : {RangeText(options)}");
        sb.AppendLine($"Heartbeats       : {(options.IncludeHeartbeats ? "included" : "left out (a record every minute that says the service is alive)")}");
        sb.AppendLine($"Device log kept  : the last {deviceLog.RetentionDays} days; older daily files are deleted (after being copied to the external location, if one is set)");
        sb.AppendLine($"Audit log        : {(auditCheck.IsValid ? "integrity VERIFIED (no record missing or altered)" : $"integrity FAILED at record #{auditCheck.FirstBrokenId}: {Flat(auditCheck.Reason)}")}");
        sb.AppendLine($"Device log       : {(deviceCheck.IsValid ? $"integrity VERIFIED ({deviceCheck.RecordCount} records)" : $"integrity FAILED at record #{deviceCheck.FirstBrokenSeq}: {Flat(deviceCheck.Reason)}")}");
        foreach (var w in deviceCheck.Warnings) sb.AppendLine($"                   note: {Flat(w)}");
        sb.AppendLine("The device log also holds a copy of every audit event; those copies are not repeated in the DEVICE LOG section below.");
        sb.AppendLine();
        sb.AppendLine("WARNING: this file contains decrypted log data. Keep it as protected as a password and delete it when it is no longer needed.");
        sb.AppendLine(new string('=', 100));
        sb.AppendLine();
        return sb.ToString();
    }

    /// <param name="section">"audit" or "device".</param>
    /// <param name="after">0 for the first page; afterwards the <see cref="LogExportPage.Next"/> of the previous page.</param>
    public LogExportPage Page(string sessionToken, string section, long after, int? limit = null)
    {
        var grant = Require(sessionToken);
        var o = grant.Options;
        var zone = Zone();
        var take = Math.Clamp(limit ?? PageRecords, 1, PageRecords);
        var text = new StringBuilder();
        var count = 0;
        var skipped = 0;
        var cursor = after;
        var done = false;
        var isAudit = section.Equals("audit", StringComparison.OrdinalIgnoreCase);
        if (!isAudit && !section.Equals("device", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Unknown log section.");

        if (after == 0) text.Append(SectionHeader(isAudit));

        while (count < take && text.Length < PageChars)
        {
            var batch = isAudit
                ? audit.After(cursor, take).Select(e => (Id: e.Id, At: e.TimestampUtc, Entry: (object)e)).ToList()
                : deviceLog.After(cursor, take).Select(r => (Id: r.Seq, At: r.TimestampUtc, Entry: (object)r)).ToList();
            if (batch.Count == 0) { done = true; break; }

            foreach (var item in batch)
            {
                cursor = item.Id;
                if (!InRange(item.At, o)) continue;
                if (isAudit) { text.AppendLine(FormatAudit((AuditEntry)item.Entry, userName, zone)); count++; }
                else
                {
                    var line = FormatDevice((DeviceLogRecord)item.Entry, userName, zone, o.IncludeHeartbeats, out var wasHeartbeat);
                    if (wasHeartbeat && !o.IncludeHeartbeats) skipped++;
                    else if (line != null) { text.AppendLine(line); count++; }
                }
                if (count >= take || text.Length >= PageChars) break;
            }
        }

        // an empty section still says so, rather than looking cut off
        if (done && after == 0 && count == 0) text.AppendLine("   (no records in this period)");
        return new LogExportPage(text.ToString(), cursor, count, skipped, done);
    }

    /// <summary>Records that the export finished (with the counts, never the file path) and ends this session's permission.</summary>
    public string Finish(string sessionToken, long auditRecords, long deviceRecords, long skippedHeartbeats)
    {
        var grant = Require(sessionToken);
        lock (_lock) _grants.Remove(sessionToken);
        audit.Append(grant.UserId, "logs.exported", $"{auditRecords} audit and {deviceRecords} device-log records ({skippedHeartbeats} heartbeats left out) - by {grant.Who}");
        return $"{Environment.NewLine}{new string('=', 100)}{Environment.NewLine}End of export: {auditRecords} audit records, {deviceRecords} device-log records" +
               $"{(skippedHeartbeats > 0 ? $", {skippedHeartbeats} heartbeat records left out" : "")}.{Environment.NewLine}";
    }

    private Grant Require(string sessionToken)
    {
        lock (_lock)
        {
            if (_grants.TryGetValue(sessionToken, out var g) && g.ExpiresUtc > clock.UtcNow) return g;
            _grants.Remove(sessionToken);
        }
        throw new InvalidOperationException("Start the export again: it needs your password, and the permission lasts 15 minutes.");
    }

    // ---- formatting (static so it can be tested on its own) ------------------------------------------

    public static string SectionHeader(bool audit) => audit
        ? $"AUDIT LOG - who did what (every block and unblock names the user){Environment.NewLine}" +
          $"{"#",6}  {"Time",-26}  {"User",-14}  {"Action",-26}  Details{Environment.NewLine}{new string('-', 100)}{Environment.NewLine}"
        : $"{Environment.NewLine}DEVICE LOG - USB devices, the services and their own events{Environment.NewLine}" +
          $"{"#",6}  {"Time",-26}  {"Event",-28}  Details{Environment.NewLine}{new string('-', 100)}{Environment.NewLine}";

    public static string FormatAudit(AuditEntry e, Func<long, string?> userName, TimeZoneInfo zone) =>
        $"{e.Id,6}  {Stamp(e.TimestampUtc, zone),-26}  {Clip(e.UserId is { } id ? userName(id) ?? $"user #{id}" : "System", 14),-14}  {Clip(e.Action, 26),-26}  {Flat(e.Details)}";

    private static readonly Dictionary<string, string> EventNames = new()
    {
        ["device.connected"] = "Device connected",
        ["device.present"] = "Device present at start",
        ["device.removed"] = "Device removed",
        ["heartbeat"] = "Heartbeat",
        ["service.start"] = "Service started",
        ["service.stop"] = "Service stopped",
        ["service.unclean_shutdown"] = "Service stopped unexpectedly",
        ["service.error"] = "Service error",
        ["service.hardening_failed"] = "Service protection failed",
        ["monitor.started"] = "Monitor started",
        ["monitor.stopped"] = "Monitor stopped",
        ["log.pruned"] = "Old log file removed",
        ["log.replicate_failed"] = "Copy to external location failed",
        ["integrity.failed"] = "Integrity check failed",
        ["supervisor.restarted_partner"] = "Partner service restarted",
    };

    /// <summary>Null for records that are not shown (the mirrored copies of audit events).</summary>
    public static string? FormatDevice(DeviceLogRecord r, Func<long, string?> userName, TimeZoneInfo zone, bool includeHeartbeats, out bool wasHeartbeat)
    {
        wasHeartbeat = r.EventType == "heartbeat";
        if (r.EventType == "audit") return null;
        if (wasHeartbeat && !includeHeartbeats) return null;

        var label = EventNames.TryGetValue(r.EventType, out var friendly) ? friendly : Flat(r.EventType);
        return $"{r.Seq,6}  {Stamp(r.TimestampUtc, zone),-26}  {Clip(label, 28),-28}  {DescribePayload(r, userName)}";
    }

    private static string DescribePayload(DeviceLogRecord r, Func<long, string?> userName)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(r.Payload); }
        catch (JsonException) { return Flat(r.Payload); }
        using (doc)
        {
            var p = doc.RootElement;
            if (p.ValueKind != JsonValueKind.Object) return Flat(r.Payload);
            string? S(string n) => p.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            bool B(string n) => p.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.True;

            if (r.EventType is "device.connected" or "device.present" or "device.removed")
            {
                var name = string.IsNullOrWhiteSpace(S("name")) ? "(unnamed device)" : S("name");
                var parts = new List<string>
                {
                    Flat(name),
                    UsbClassNames.Describe(S("classCode"), B("massStorage")),
                    $"VID {S("vendorId") ?? "?"} PID {S("productId") ?? "?"}",
                    $"serial {(string.IsNullOrWhiteSpace(S("serial")) ? "none" : Flat(S("serial"), 80))}",
                };
                if (r.EventType != "device.removed" && S("decision") is { } decision)
                    parts.Add($"{(decision == "Block" ? "BLOCKED" : "ALLOWED")} ({Flat(S("reason"))})");
                if (p.TryGetProperty("sampUserId", out var su) && su.ValueKind == JsonValueKind.Number && su.TryGetInt64(out var uid))
                    parts.Add($"USB was unblocked by {userName(uid) ?? $"user #{uid}"}");
                if (!string.IsNullOrWhiteSpace(S("windowsUser"))) parts.Add($"Windows user {Flat(S("windowsUser"), 80)}");
                if (!string.IsNullOrWhiteSpace(S("enforcementError"))) parts.Add($"ENFORCEMENT ERROR: {Flat(S("enforcementError"))}");
                return string.Join(" | ", parts);
            }

            // anything else: its fields as "name: value", so no event is ever shown as raw JSON
            var fields = p.EnumerateObject().Select(f => $"{f.Name}: {Flat(f.Value.ValueKind == JsonValueKind.String ? f.Value.GetString() : f.Value.ToString())}").ToList();
            return fields.Count == 0 ? "" : string.Join(", ", fields);
        }
    }

    public static string Stamp(DateTime utc, TimeZoneInfo zone)
    {
        var u = DateTime.SpecifyKind(utc, DateTimeKind.Utc);
        var local = TimeZoneInfo.ConvertTimeFromUtc(u, zone);
        var offset = zone.GetUtcOffset(u);
        return $"{local:yyyy-MM-dd HH:mm:ss} {(offset < TimeSpan.Zero ? "-" : "+")}{offset.Duration():hh\\:mm}";
    }

    /// <summary>
    /// One line, plain text. Device names and other text come from outside (a USB device chooses its own name), so line breaks and
    /// control characters are turned into spaces: nobody can make a name that forges a second record.
    /// </summary>
    public static string Flat(string? s, int max = 600)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(Math.Min(s.Length, max));
        foreach (var c in s)
        {
            if (sb.Length >= max) { sb.Append('…'); break; }
            sb.Append(char.IsControl(c) ? ' ' : c);
        }
        return sb.ToString().Trim();
    }

    private static string Clip(string s, int max) => s.Length <= max ? Flat(s, max) : Flat(s, max - 1) + "…";

    private static bool InRange(DateTime at, LogExportOptions o) =>
        (o.FromUtc is not { } from || at >= from) && (o.ToUtc is not { } to || at < to);

    private string RangeText(LogExportOptions o)
    {
        var zone = Zone();
        if (o.FromUtc is null && o.ToUtc is null) return "everything that is still kept";
        string D(DateTime d) => Stamp(d, zone);
        return o.FromUtc is { } f && o.ToUtc is { } t ? $"from {D(f)} up to {D(t)}"
             : o.FromUtc is { } f2 ? $"from {D(f2)} onwards" : $"up to {D(o.ToUtc!.Value)}";
    }

    private TimeZoneInfo Zone()
    {
        var id = settings.Get(SettingKeys.TimeZoneId);
        if (string.IsNullOrWhiteSpace(id)) return TimeZoneInfo.Local;
        try { return TimeZoneInfo.FindSystemTimeZoneById(id); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }
}
