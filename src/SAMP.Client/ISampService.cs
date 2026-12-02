namespace SAMP.Client;

/// <summary>Everything the UI can ask of the service. The session token is held inside the implementation.</summary>
public interface ISampService
{
    bool HasSession { get; }
    /// <summary>Raised when the service rejects the session (idle timeout, revoked, account disabled).</summary>
    event Action? SessionExpired;

    Task<Result<bool>> NeedsSetupAsync();
    /// <summary>Returns the one-time recovery key.</summary>
    Task<Result<string>> SetupAsync(string username, string displayName, string password, string uninstallPassword);
    /// <summary>Resets an Admin password with the recovery key; returns the replacement recovery key.</summary>
    Task<Result<string>> RecoverAsync(string recoveryKey, string username, string newPassword);
    Task<Result<bool>> IsBlockedPublicAsync();
    /// <summary>Devices SAMP has blocked since <paramref name="afterId"/>; pass -1 on the first call to just learn the current id. Works without signing in.</summary>
    Task<Result<BlockAlertsInfo>> GetBlockAlertsAsync(long afterId);
    Task<Result<NetNoticesInfo>> GetNetNoticesAsync(long afterId);

    Task<Result<LoginInfo>> LoginAsync(string username, string password);
    Task<Result<bool>> LogoutAsync();
    Task<Result<bool>> VerifyPasswordAsync(string password);
    Task<Result<bool>> ChangePasswordAsync(string current, string @new);

    Task<Result<StatusInfo>> GetStatusAsync();
    /// <summary>With <paramref name="untilReboot"/> (Admin only) the window ends when the PC restarts instead of after a duration.</summary>
    /// <summary>The service re-checks <paramref name="password"/> and, for Operators, the IT unlock code <paramref name="totp"/>.</summary>
    Task<Result<bool>> UnblockAsync(int? minutes, bool untilReboot = false, string? password = null, string? totp = null);
    Task<Result<bool>> BlockAsync();

    /// <summary>Internet block state, readable by every signed-in user; only Admins can change it.</summary>
    Task<Result<InternetStatusInfo>> GetInternetStatusAsync();
    /// <summary>Admins unblock with their password; Operators with their password and the IT unlock code.</summary>
    Task<Result<bool>> UnblockInternetAsync(int? minutes, bool untilReboot = false, string? password = null, string? totp = null);
    Task<Result<bool>> BlockInternetAsync();
    Task<Result<TotpStatusInfo>> GetTotpStatusAsync();
    Task<Result<SystemLoadInfo>> GetSystemLoadAsync();
    /// <summary>Admin only. Stores the shared key after checking the code the authenticator app shows for it.</summary>
    Task<Result<bool>> ProvisionTotpAsync(string password, string secret, int periodSeconds, string code);
    Task<Result<bool>> ClearTotpAsync(string password);
    Task<Result<InternetSettingsInfo>> GetInternetSettingsAsync();
    Task<Result<bool>> SetInternetEnabledAsync(bool enabled);
    Task<Result<bool>> SetInternetDurationAsync(int minutes, bool applyToCurrent);
    Task<Result<bool>> SetInternetMaxAsync(int minutes);
    Task<Result<bool>> SetInternetNetworksAsync(string networks);
    /// <summary>Admin only: whether connections made by Windows itself are recorded in the Network Log (hidden by default).</summary>
    Task<Result<bool>> SetNetLogWindowsTrafficAsync(bool enabled);
    /// <summary>Admin only: connections the internet block stopped, newest first.</summary>
    /// <param name="kind">"blocked", "allowed" (recorded conversations) or "all".</param>
    Task<Result<List<NetBlockRow>>> QueryNetBlocksAsync(DateTime? fromUtc, DateTime? toUtc, int limit, string kind = "all");
    Task<Result<NetCaptureStatusInfo>> GetNetCaptureStatusAsync();

    Task<Result<List<UserInfo>>> ListUsersAsync();
    Task<Result<UserInfo>> CreateUserAsync(string username, string displayName, string password, string role, bool mustChangePassword);
    Task<Result<bool>> SetUserActiveAsync(long userId, bool active);
    Task<Result<bool>> SetUserRoleAsync(long userId, string role);
    Task<Result<bool>> ResetUserPasswordAsync(long userId, string password);

    Task<Result<List<RuleInfo>>> ListRulesAsync();
    Task<Result<bool>> SaveRuleAsync(RuleInfo rule);
    Task<Result<bool>> DeleteRuleAsync(long id);

    Task<Result<SettingsInfo>> GetSettingsAsync();
    Task<Result<bool>> SetDurationAsync(int minutes, bool applyToCurrent);
    Task<Result<bool>> SetMaxAsync(int minutes);
    Task<Result<bool>> SetExternalLogPathAsync(string path);
    /// <summary>Display time zone for logs; empty = the machine's own zone.</summary>
    Task<Result<bool>> SetTimeZoneAsync(string timeZoneId);
    Task<Result<bool>> ChangeUninstallPasswordAsync(string? current, string? adminPassword, string @new);

    Task<Result<IntegrityInfo>> GetIntegrityAsync();
    Task<Result<bool>> AcknowledgeIntegrityAsync();
    Task<Result<List<AuditRow>>> QueryAuditAsync(int limit);
    Task<Result<VerifyInfo>> VerifyAuditAsync();
    Task<Result<List<DeviceLogRow>>> QueryDeviceLogAsync(DateTime? fromUtc, DateTime? toUtc, int limit);
    Task<Result<VerifyInfo>> VerifyDeviceLogAsync();

    // ---- Admin only: decrypted, readable log export (the app writes the file) and the retention setting ----
    Task<Result<LogExportStartInfo>> StartLogExportAsync(string password, DateTime? fromUtc, DateTime? toUtc, bool includeHeartbeats);
    Task<Result<LogExportPageInfo>> GetLogExportPageAsync(string section, long after);
    Task<Result<LogExportFinishInfo>> FinishLogExportAsync(long auditRecords, long deviceRecords, long skippedHeartbeats);
    Task<Result<bool>> SetLogRetentionAsync(int days);
    Task<Result<bool>> SetStealthModeAsync(bool enabled);
    /// <summary>Read-only device activity for any signed-in user, newest first.</summary>
    Task<Result<List<DeviceEventRow>>> QueryDeviceEventsAsync(int limit);
}
