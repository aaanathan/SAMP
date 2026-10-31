using SAMP.Client;

namespace SAMP.App.Core;

public sealed record AlertLine(string Name, string Detail);

/// <summary>What the "device blocked" popup shows: a title, up to three devices, and how many more there were.</summary>
public sealed record BlockAlertContent(string Title, IReadOnlyList<AlertLine> Lines, int More)
{
    public bool HasMore => More > 0;
    public string MoreText => $"+ {More} more";
}

public static class BlockAlertText
{
    public const string Product = "SAMP – StandAlone Machine Protector";

    /// <summary>Plain-language reason for the block, from what the service recorded.</summary>
    public static string Why(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason)) return "Blocked by SAMP";
        if (reason.Equals("mass storage blocked globally", StringComparison.OrdinalIgnoreCase)) return "USB storage is blocked on this PC";
        const string prefix = "rule '";
        if (reason.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && reason.EndsWith('\''))
            return $"Blocked by rule “{reason[prefix.Length..^1]}”";
        return char.ToUpperInvariant(reason[0]) + reason[1..];
    }

    /// <summary>Newest first. One device: "USB device blocked"; several: "3 USB devices blocked".</summary>
    public static BlockAlertContent Format(IReadOnlyList<BlockAlertInfo> alerts, int maxLines = 3)
    {
        var newestFirst = alerts.OrderByDescending(a => a.Id).ToList();
        var title = newestFirst.Count == 1 ? "USB device blocked" : $"{newestFirst.Count} USB devices blocked";
        var lines = newestFirst.Take(maxLines).Select(a => new AlertLine(a.Name, $"{a.ClassName} · {Why(a.Reason)}")).ToList();
        return new BlockAlertContent(title, lines, Math.Max(0, newestFirst.Count - maxLines));
    }
}
