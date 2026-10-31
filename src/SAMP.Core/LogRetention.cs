namespace SAMP.Core;

/// <summary>How long the encrypted daily device-log files are kept. (The audit table is append-only and is never pruned.)</summary>
public static class LogRetention
{
    public const int DefaultDays = 30;
    public const int MinDays = 7;
    public const int MaxDays = 3650;

    /// <summary>The saved value, or the default when nothing valid has been saved.</summary>
    public static int FromSetting(string? saved) =>
        int.TryParse(saved, out var days) && days is >= MinDays and <= MaxDays ? days : DefaultDays;
}
