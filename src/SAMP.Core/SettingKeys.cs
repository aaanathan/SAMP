namespace SAMP.Core;

public static class SettingKeys
{
    public const string UninstallPasswordHash = "uninstall.password_hash";
    public const string UninstallFailedAttempts = "uninstall.failed_attempts";
    public const string UninstallLockedUntilUtc = "uninstall.locked_until_utc";
    public const string RecoveryKeyHash = "recovery.key_hash";
    public const string RecoveryFailedAttempts = "recovery.failed_attempts";
    public const string RecoveryLockedUntilUtc = "recovery.locked_until_utc";
    public const string IntegrityAlert = "integrity.alert";
    public const string UnblockDurationMinutes = "usb.unblock_duration_minutes";
    public const string MaxUnblockMinutes = "usb.max_unblock_minutes";
    public const string ExternalLogPath = "log.external_path";
    public const string LogRetentionDays = "log.retention_days";
    public const string TimeZoneId = "display.timezone";
    public const string StealthMode = "alerts.stealth";               // "1" = never show the "device blocked" popup (blocking and logging go on)
    public const string InternetControlEnabled = "net.enabled";
    public const string InternetAllowedNetworks = "net.allowed_networks";
    public const string InternetDurationMinutes = "net.unblock_duration_minutes";
    public const string InternetMaxMinutes = "net.max_unblock_minutes";
    public const string NetLogWindowsTraffic = "netlog.windows_traffic"; // "1" = also record connections that Windows itself made (hidden by default)
    public const string TotpSecret = "totp.secret";                   // base64 of the machine-protected shared secret
    public const string TotpPeriodSeconds = "totp.period_seconds";
    public const string TotpFailedAttempts = "totp.failed_attempts";
    public const string TotpLockedUntilUtc = "totp.locked_until_utc";
    public const string TotpLastStepPrefix = "totp.last_step.";       // + purpose (usb / internet / enrol)
}
