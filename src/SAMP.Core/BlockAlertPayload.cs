using System.Text;
using System.Text.Json;

namespace SAMP.Core;

/// <summary>
/// Blocked-device alerts packed into one command-line argument, so the service can hand them to the app it starts in the user's session.
/// Device names come from the device itself and so are untrusted: the text is JSON inside base64url (no quoting or shell characters to
/// break out of), and decoding limits the size, the number of alerts and the length of every string.
/// </summary>
public static class BlockAlertPayload
{
    public const int MaxAlerts = 10;
    public const int MaxTextLength = 120;
    public const int MaxEncodedLength = 16_000;

    private sealed record Item(long Id, long Ts, string Name, string ClassName, string Reason);

    public static string Encode(IEnumerable<DeviceBlockAlert> alerts)
    {
        var items = alerts.TakeLast(MaxAlerts).Select(a => new Item(a.Id, a.TimestampUtc.Ticks, Clip(a.Name), Clip(a.ClassName), Clip(a.Reason))).ToList();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(items);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>False (and an empty list) for anything that is not a well-formed payload; never throws.</summary>
    public static bool TryDecode(string? text, out IReadOnlyList<DeviceBlockAlert> alerts)
    {
        alerts = Array.Empty<DeviceBlockAlert>();
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxEncodedLength) return false;
        try
        {
            var b64 = text.Replace('-', '+').Replace('_', '/');
            b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
            var items = JsonSerializer.Deserialize<List<Item>>(Convert.FromBase64String(b64));
            if (items is null) return false;
            alerts = items.Where(i => i is not null && i.Id >= 0)
                          .Take(MaxAlerts)
                          .Select(i => new DeviceBlockAlert(i.Id, new DateTime(Math.Clamp(i.Ts, DateTime.MinValue.Ticks, DateTime.MaxValue.Ticks), DateTimeKind.Utc),
                                                            Clip(i.Name), Clip(i.ClassName), null, null, Clip(i.Reason)))
                          .ToList();
            return alerts.Count > 0;
        }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static string Clip(string? s)
    {
        var t = new string((s ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return t.Length > MaxTextLength ? t[..MaxTextLength] : t;
    }
}
