namespace SAMP.Client;

public sealed record Result<T>(bool Ok, T? Value, string? Error, string? Code)
{
    public static Result<T> Success(T value) => new(true, value, null, null);
    public static Result<T> Fail(string? error, string? code = null) => new(false, default, error ?? "Request failed.", code);
}

public sealed record UserInfo(long Id, string Username, string DisplayName, string Role, bool IsActive, bool MustChangePassword,
    DateTime? LockedUntilUtc, DateTime? LastLoginUtc)
{
    public bool IsAdmin => Role == "Admin";
    public bool CanUnblock => Role is "Admin" or "Operator";
}

public sealed record LoginInfo(string Token, UserInfo User);

public sealed record StatusInfo(bool IsBlocked, DateTime? ExpiresAtUtc, double? RemainingSeconds, int DurationMinutes, int MaxMinutes, bool IntegrityAlert = false, bool UntilReboot = false, string? TimeZoneId = null);

/// <summary>State of the internet block. <see cref="Enabled"/> false means SAMP is not managing the internet at all.</summary>
public sealed record InternetStatusInfo(bool Enabled, bool IsBlocked, DateTime? ExpiresAtUtc, double? RemainingSeconds, bool UntilReboot,
    int DurationMinutes, int MaxMinutes);

public sealed record LogExportStartInfo(string Header);
public sealed record LogExportPageInfo(string Text, long Next, int Count, int Skipped, bool Done);
public sealed record LogExportFinishInfo(string Footer);

/// <summary>One device SAMP has just blocked.</summary>
public sealed record BlockAlertInfo(long Id, DateTime TimestampUtc, string Name, string ClassName, string? VendorId, string? ProductId, string Reason);

/// <summary>One "the internet has been blocked" message for the person at the PC.</summary>
public sealed record NetNoticeInfo(long Id, DateTime TimestampUtc, string Text);
/// <summary>Notices since the id the caller passed. <see cref="LatestId"/> is where the service is now.</summary>
public sealed record NetNoticesInfo(long LatestId, List<NetNoticeInfo> Notices);

/// <summary>Newly blocked devices since the id the caller passed. <see cref="LatestId"/> is where the service is now.</summary>
public sealed record BlockAlertsInfo(long LatestId, List<BlockAlertInfo> Alerts);

/// <summary>The shared IT unlock code: <see cref="Provisioned"/> when set up on this PC, <see cref="RequiredForYou"/> when the signed-in user must enter it to unblock.</summary>
public sealed record SystemLoadInfo(long AgentBytes, int ProcessCount, long SystemTotalBytes, long SystemUsedBytes, string? Breakdown = null);
public sealed record TotpStatusInfo(bool Provisioned, bool RequiredForYou, int PeriodSeconds);

public sealed record InternetSettingsInfo(bool Enabled, int DurationMinutes, int MaxMinutes, string AllowedNetworks, string DefaultNetworks, string BuiltInNetworks, bool LogWindowsTraffic = false);

/// <summary>One connection the internet block stopped: which program tried to reach which address (and host name, when Windows had just looked it up).</summary>
public sealed record NetBlockRow(long Seq, DateTime TimestampUtc, string Process, string Path, int ProcessId, string RemoteIp, int RemotePort,
    string Protocol, string Hostname, int Count, bool WindowsTraffic, string Result = "Blocked", string Direction = "Out",
    long BytesOut = 0, long BytesIn = 0, long Packets = 0)
{
    [System.Text.Json.Serialization.JsonIgnore] public string SentText => Size(BytesOut);
    [System.Text.Json.Serialization.JsonIgnore] public string ReceivedText => Size(BytesIn);

    public static string Size(long bytes) =>
        bytes <= 0 ? "" : bytes < 1024 ? bytes + " B" : bytes < 1024 * 1024 ? $"{bytes / 1024.0:0.#} KB" : bytes < 1024L * 1024 * 1024 ? $"{bytes / 1048576.0:0.#} MB" : $"{bytes / 1073741824.0:0.##} GB";
}

/// <summary>What the packet capture is doing: "running", "npcap-missing", "error" or "starting".</summary>
public sealed record NetCaptureStatusInfo(string State, string Detail, int Adapters, long Dropped, DateTime? LastFlushUtc);

public sealed record IntegrityInfo(bool Alerting, string? Details);

public sealed record SettingsInfo(int DurationMinutes, int MaxMinutes, string? ExternalLogPath, bool UninstallPasswordSet, int RetentionDays, string? TimeZoneId = null, bool StealthMode = false);

public sealed record RuleInfo(long Id, string Name, bool Enabled, string Action, string MatchType, string Value, string Scope, string? Note, bool DontLog = false)
{
    /// <summary>The small second line in the rules list: when the rule applies and whether its devices are logged.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string Subtitle => string.Join(" · ", new[] { Scope == "OnlyWhenLocked" ? "While USB is blocked" : null, DontLog ? "Not logged" : null }.Where(x => x != null));
}

public sealed record AuditRow(long Id, DateTime TimestampUtc, long? UserId, string Action, string? Details, string? UserName = null);

/// <summary>One line of the read-only device activity table: what happened to which device, and whether it was allowed.</summary>
public sealed record DeviceEventRow(long Seq, DateTime TimestampUtc, string EventName, string Decision, string Name, string Serial,
    string ClassName, string? VendorId, string? ProductId, string Reason);

public sealed record DeviceLogRow(long Seq, DateTime TimestampUtc, string EventType, string Payload);

public sealed record VerifyInfo(bool IsValid, long? FirstBrokenId, long? FirstBrokenSeq, string? Reason, List<string>? Warnings, long? RecordCount)
{
    public long? BrokenAt => FirstBrokenSeq ?? FirstBrokenId;
}
