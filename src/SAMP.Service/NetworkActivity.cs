using System.Text.Json;
using SAMP.Logging;

namespace SAMP.Service;

/// <summary>Reads the recorded network rows back for the Network Log page, newest first: connections SAMP blocked and the conversations it saw.</summary>
public static class NetworkActivity
{
    /// <param name="kind">"blocked", "allowed" (conversations) or anything else for both.</param>
    public static IReadOnlyList<object> Recent(DeviceLog log, DateTime? fromUtc, DateTime? toUtc, int limit, string? kind = null)
    {
        var types = kind?.ToLowerInvariant() switch
        {
            "blocked" => new[] { NetBlockRecorder.EventType },
            "allowed" => new[] { NetFlowRecorder.EventType },
            _ => new[] { NetBlockRecorder.EventType, NetFlowRecorder.EventType },
        };
        var rows = new List<object>();
        foreach (var r in log.QueryEvents(types, limit, fromUtc, toUtc).OrderByDescending(r => r.Seq))
        {
            try
            {
                using var doc = JsonDocument.Parse(r.Payload);
                var p = doc.RootElement;
                string S(string n) => p.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() ?? "" : "";
                int N(string n, int d) => p.TryGetProperty(n, out var e) && e.TryGetInt32(out var v) ? v : d;
                long L(string n) => p.TryGetProperty(n, out var e) && e.TryGetInt64(out var v) ? v : 0;
                var blocked = r.EventType == NetBlockRecorder.EventType;
                rows.Add(new
                {
                    seq = r.Seq,
                    timestampUtc = r.TimestampUtc,
                    process = S("process"),
                    path = S("path"),
                    processId = N("pid", 0),
                    remoteIp = S("remoteIp"),
                    remotePort = N("remotePort", 0),
                    protocol = S("protocol"),
                    hostname = S("hostname"),
                    count = N("count", 1),
                    skippedEarlier = N("skippedEarlier", 0),
                    windowsTraffic = p.TryGetProperty("windows", out var w) && w.ValueKind == JsonValueKind.True,
                    result = blocked ? "Blocked" : "Allowed",
                    direction = blocked ? "Out" : S("direction"),
                    bytesOut = L("bytesOut"),
                    bytesIn = L("bytesIn"),
                    packets = L("packets"),
                });
            }
            catch (JsonException) { /* a malformed entry is skipped here; Verify on the log pages reports integrity problems */ }
        }
        return rows;
    }
}
