using System.Text.Json;
using SAMP.Core;
using SAMP.Logging;

namespace SAMP.Service;

/// <summary>
/// The read-only "device activity" view every signed-in user may see: connections, removals and the allow/block decision,
/// reduced to what a person needs (name, serial, class). Raw payloads (Windows user, instance ids) stay Admin-only.
/// </summary>
public static class DeviceActivity
{
    private static readonly string[] Types = ["device.connected", "device.present", "device.removed"];

    public static IReadOnlyList<object> Recent(DeviceLog log, int limit)
    {
        var rows = new List<object>();
        foreach (var r in log.QueryEvents(Types, limit))
        {
            try
            {
                using var doc = JsonDocument.Parse(r.Payload);
                var p = doc.RootElement;
                string? S(string n) => p.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
                var mass = p.TryGetProperty("massStorage", out var m) && m.ValueKind == JsonValueKind.True;
                var decision = S("decision");

                rows.Add(new
                {
                    seq = r.Seq,
                    timestampUtc = r.TimestampUtc,
                    eventName = r.EventType switch
                    {
                        "device.connected" => "Connected",
                        "device.present" => "Already attached",
                        _ => "Disconnected",
                    },
                    decision = decision switch { "Allow" => "Allowed", "Block" => "Blocked", _ => "" },
                    name = string.IsNullOrWhiteSpace(S("name")) ? "(unnamed device)" : S("name"),
                    serial = S("serial") ?? "",
                    className = UsbClassNames.Describe(S("classCode"), mass),
                    vendorId = S("vendorId"),
                    productId = S("productId"),
                    reason = S("reason") ?? "",
                });
            }
            catch (JsonException) { /* a malformed entry is skipped here; Verify on the log pages reports integrity problems */ }
        }
        return rows;
    }
}
