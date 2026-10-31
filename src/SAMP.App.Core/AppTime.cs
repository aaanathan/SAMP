using SAMP.Client;

namespace SAMP.App.Core;

/// <summary>
/// The time zone log timestamps are shown in. Stored times are always UTC; the Admin picks the display zone in Settings
/// (empty = the machine's own zone). Screens re-read it each time they are opened.
/// </summary>
public static class AppTime
{
    public static TimeZoneInfo Zone { get; private set; } = TimeZoneInfo.Local;

    public static string Description => $"Times shown in {Zone.DisplayName}";

    public static void Set(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) { Zone = TimeZoneInfo.Local; return; }
        try { Zone = TimeZoneInfo.FindSystemTimeZoneById(id); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException) { Zone = TimeZoneInfo.Local; }
    }

    public static DateTime ToDisplay(DateTime utc) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Zone);

    /// <summary>A date/time the user picked, read in the display zone, as UTC.</summary>
    public static DateTime? ToUtc(DateTime? picked)
    {
        if (picked is not { } d) return null;
        var unspecified = DateTime.SpecifyKind(d, DateTimeKind.Unspecified);
        try { return TimeZoneInfo.ConvertTimeToUtc(unspecified, Zone); }
        catch (ArgumentException) { return d.ToUniversalTime(); }   // time falls in a DST gap
    }

    public static async Task RefreshAsync(ISampService svc)
    {
        var r = await svc.GetSettingsAsync();
        if (r.Ok) Set(r.Value!.TimeZoneId);
    }
}
