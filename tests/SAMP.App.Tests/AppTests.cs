using SAMP.App.Core;
using SAMP.Client;
using SAMP.Core;

namespace SAMP.AppTests;

public sealed class Clock : IClock
{
    public DateTime UtcNow { get; set; } = new(2026, 1, 1, 8, 0, 0, DateTimeKind.Utc);
    public void Advance(TimeSpan t) => UtcNow += t;
}

public sealed class FakeService(Clock clock) : ISampService
{
    public bool NeedsSetup { get; set; }
    public bool Unreachable { get; set; }
    public bool HasSession { get; private set; }
    public bool IsBlocked { get; set; } = true;
    public DateTime? Expires { get; set; }
    public string Role { get; set; } = "Admin";
    public bool MustChange { get; set; }
    public string Password { get; set; } = "pw";
    public int LogoutCalls { get; private set; }
    public int StatusCalls { get; private set; }
    public int? LastUnblockMinutes { get; private set; }
    public (string, string, string, string)? SetupArgs { get; private set; }
    public RuleInfo? SavedRule { get; private set; }
    public event Action? SessionExpired;
    public void RaiseExpired() { HasSession = false; SessionExpired?.Invoke(); }

    private static Result<T> Unreach<T>() => Result<T>.Fail("The SAMP service is not reachable.", "unreachable");
    private static Result<bool> Yes => Result<bool>.Success(true);

    public Task<Result<bool>> NeedsSetupAsync() => Task.FromResult(Unreachable ? Unreach<bool>() : Result<bool>.Success(NeedsSetup));
    public Task<Result<string>> SetupAsync(string u, string d, string p, string up) { SetupArgs = (u, d, p, up); NeedsSetup = false; return Task.FromResult(Result<string>.Success("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH")); }
    public string RecoveryKeyValid { get; set; } = "KEY";
    public Task<Result<string>> RecoverAsync(string key, string user, string pw) =>
        Task.FromResult(key == RecoveryKeyValid ? Result<string>.Success("NEWK-NEWK") : Result<string>.Fail("The recovery key is not valid.", "invalid_recovery_key"));
    public bool IntegrityAlerting { get; set; }
    public bool IntegrityAcked { get; private set; }
    public Task<Result<IntegrityInfo>> GetIntegrityAsync() => Task.FromResult(Result<IntegrityInfo>.Success(new(IntegrityAlerting && !IntegrityAcked, "devicelog@7: tampered")));
    public Task<Result<bool>> AcknowledgeIntegrityAsync() { IntegrityAcked = true; return Task.FromResult(Yes); }
    public Task<Result<bool>> IsBlockedPublicAsync() => Task.FromResult(Result<bool>.Success(IsBlocked));

    // ---- "device blocked" alerts ----
    public List<BlockAlertInfo> BlockAlerts { get; } = new();
    public long AlertCursorSeen { get; private set; } = long.MinValue;
    public int AlertPolls { get; private set; }
    public bool AlertsFail { get; set; }
    public void Block(string name, string cls = "Mass Storage", string reason = "mass storage blocked globally") =>
        BlockAlerts.Add(new BlockAlertInfo(BlockAlerts.Count == 0 ? 1 : BlockAlerts.Max(a => a.Id) + 1, clock.UtcNow, name, cls, "0781", "5567", reason));
    public Task<Result<BlockAlertsInfo>> GetBlockAlertsAsync(long afterId)
    {
        AlertPolls++; AlertCursorSeen = afterId;
        if (AlertsFail) return Task.FromResult(Result<BlockAlertsInfo>.Fail("service busy"));
        var latest = BlockAlerts.Count == 0 ? 0 : BlockAlerts.Max(a => a.Id);
        var items = afterId < 0 ? new List<BlockAlertInfo>() : BlockAlerts.Where(a => a.Id > afterId).ToList();
        return Task.FromResult(Result<BlockAlertsInfo>.Success(new BlockAlertsInfo(latest, items)));
    }

    public List<NetNoticeInfo> NetNotices { get; } = new();
    public Task<Result<NetNoticesInfo>> GetNetNoticesAsync(long afterId)
    {
        var latest = NetNotices.Count == 0 ? 0 : NetNotices.Max(n => n.Id);
        var items = afterId < 0 ? new List<NetNoticeInfo>() : NetNotices.Where(n => n.Id > afterId).ToList();
        return Task.FromResult(Result<NetNoticesInfo>.Success(new NetNoticesInfo(latest, items)));
    }

    public Task<Result<LoginInfo>> LoginAsync(string u, string p)
    {
        if (p != Password) return Task.FromResult(Result<LoginInfo>.Fail("Invalid username or password.", "invalid_credentials"));
        HasSession = true;
        return Task.FromResult(Result<LoginInfo>.Success(new LoginInfo("tok", new UserInfo(1, u, u, Role, true, MustChange, null, null))));
    }

    public Task<Result<bool>> LogoutAsync() { LogoutCalls++; HasSession = false; return Task.FromResult(Yes); }
    public Task<Result<bool>> VerifyPasswordAsync(string p) => Task.FromResult(Result<bool>.Success(p == Password));
    public Task<Result<bool>> ChangePasswordAsync(string c, string n)
    {
        if (c != Password) return Task.FromResult(Result<bool>.Fail("Current password is incorrect.", "unauthorized"));
        Password = n; MustChange = false; return Task.FromResult(Yes);
    }

    public Task<Result<StatusInfo>> GetStatusAsync()
    {
        StatusCalls++;
        var rem = Expires is { } e ? (e - clock.UtcNow).TotalSeconds : (double?)null;
        return Task.FromResult(Result<StatusInfo>.Success(new StatusInfo(IsBlocked, Expires, rem, 120, 600, IntegrityAlerting, LastUntilReboot && !IsBlocked)));
    }

    public bool LastUntilReboot;

    // ---- internet control ----
    public bool NetEnabled { get; set; }
    public bool NetBlocked { get; set; } = true;
    public bool NetUntilReboot { get; set; }
    public int? LastNetMinutes { get; set; }
    public string NetNetworks { get; set; } = "10.0.0.0/8";
    public Task<Result<InternetStatusInfo>> GetInternetStatusAsync() => Task.FromResult(Result<InternetStatusInfo>.Success(
        new InternetStatusInfo(NetEnabled, NetBlocked, NetBlocked || NetUntilReboot ? null : clock.UtcNow.AddMinutes(LastNetMinutes ?? 120), null, NetUntilReboot, 120, 600)));
    public Task<Result<bool>> UnblockInternetAsync(int? minutes, bool untilReboot = false, string? password = null, string? totp = null)
    { if (Reauth(password, totp) is { } refused) return Task.FromResult(refused); LastNetMinutes = minutes; NetUntilReboot = untilReboot; NetBlocked = false; return Task.FromResult(Yes); }
    public Task<Result<bool>> BlockInternetAsync() { NetBlocked = true; NetUntilReboot = false; return Task.FromResult(Yes); }
    public int InternetSettingsReads { get; private set; }
    public Task<Result<InternetSettingsInfo>> GetInternetSettingsAsync() { InternetSettingsReads++; return Task.FromResult(Result<InternetSettingsInfo>.Success(
        new InternetSettingsInfo(NetEnabled, 120, 600, NetNetworks, "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", "127.0.0.0/8"))); }
    public Task<Result<bool>> SetInternetEnabledAsync(bool enabled) { NetEnabled = enabled; NetBlocked = true; return Task.FromResult(Yes); }
    public Task<Result<bool>> SetInternetDurationAsync(int minutes, bool applyToCurrent) => Task.FromResult(Yes);
    public Task<Result<bool>> SetInternetMaxAsync(int minutes) => Task.FromResult(Yes);
    public Task<Result<bool>> SetInternetNetworksAsync(string networks)
    {
        if (networks.Contains("banana")) return Task.FromResult(Result<bool>.Fail("These entries are not valid networks: banana."));
        NetNetworks = networks; return Task.FromResult(Yes);
    }
    // ---- the IT unlock code (the fake behaves like the service: password first, then the code for Operators) ----
    public bool TotpProvisioned { get; set; }
    public bool TotpRequiredForUser { get; set; }
    public string GoodCode { get; set; } = "123456";
    public string? LastPasswordSent { get; private set; }
    public string? LastCodeSent { get; private set; }
    public (string Password, string Secret, int Period, string Code)? ProvisionedWith { get; private set; }
    public Task<Result<SystemLoadInfo>> GetSystemLoadAsync() => Task.FromResult(Result<SystemLoadInfo>.Success(new SystemLoadInfo(150L * 1024 * 1024, 3, 16L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024)));
    public Task<Result<TotpStatusInfo>> GetTotpStatusAsync() => Task.FromResult(Result<TotpStatusInfo>.Success(new TotpStatusInfo(TotpProvisioned, TotpProvisioned && TotpRequiredForUser, 300)));
    public Task<Result<bool>> ProvisionTotpAsync(string password, string secret, int periodSeconds, string code)
    {
        if (password != "pw") return Task.FromResult(Result<bool>.Fail("Password is incorrect.", "invalid_credentials"));
        if (code != GoodCode) return Task.FromResult(Result<bool>.Fail("The code does not match this key.", null));
        ProvisionedWith = (password, secret, periodSeconds, code); TotpProvisioned = true;
        return Task.FromResult(Yes);
    }
    public Task<Result<bool>> ClearTotpAsync(string password)
    {
        if (password != "pw") return Task.FromResult(Result<bool>.Fail("Password is incorrect.", "invalid_credentials"));
        TotpProvisioned = false; return Task.FromResult(Yes);
    }
    private Result<bool>? Reauth(string? password, string? totp)
    {
        LastPasswordSent = password; LastCodeSent = totp;
        if (password != "pw") return Result<bool>.Fail("Password is incorrect.", "invalid_credentials");
        if (TotpProvisioned && TotpRequiredForUser && totp != GoodCode) return Result<bool>.Fail("That code is wrong or has expired. Ask the IT Admin for the current code.", "totp_invalid");
        return null;
    }

    public Task<Result<bool>> UnblockAsync(int? minutes, bool untilReboot = false, string? password = null, string? totp = null)
    {
        if (Reauth(password, totp) is { } refused) return Task.FromResult(refused);
        LastUnblockMinutes = minutes; LastUntilReboot = untilReboot; IsBlocked = false; Expires = untilReboot ? null : clock.UtcNow.AddMinutes(minutes ?? 120); return Task.FromResult(Yes);
    }

    public Task<Result<bool>> BlockAsync() { IsBlocked = true; Expires = null; LastUntilReboot = false; return Task.FromResult(Yes); }

    public List<UserInfo> Users { get; } = new() { new(1, "admin", "Admin", "Admin", true, false, null, null), new(2, "bob", "Bob", "Operator", true, false, null, null) };
    public Task<Result<List<UserInfo>>> ListUsersAsync() => Task.FromResult(Result<List<UserInfo>>.Success(Users.ToList()));
    public Task<Result<UserInfo>> CreateUserAsync(string u, string d, string p, string r, bool m)
    {
        var x = new UserInfo(Users.Count + 1, u, d, r, true, m, null, null); Users.Add(x); return Task.FromResult(Result<UserInfo>.Success(x));
    }
    public Task<Result<bool>> SetUserActiveAsync(long id, bool a) => Task.FromResult(Yes);
    public Task<Result<bool>> SetUserRoleAsync(long id, string r) => Task.FromResult(Yes);
    public Task<Result<bool>> ResetUserPasswordAsync(long id, string p) => Task.FromResult(Yes);

    public List<RuleInfo> StoredRules { get; } = new();
    public int RuleSaveCalls { get; private set; }
    public long? DeletedRuleId { get; private set; }
    public Task<Result<List<RuleInfo>>> ListRulesAsync() => Task.FromResult(Result<List<RuleInfo>>.Success(StoredRules.ToList()));
    public Task<Result<bool>> SaveRuleAsync(RuleInfo r)
    {
        RuleSaveCalls++;
        SavedRule = r;
        var saved = r.Id == 0 ? r with { Id = StoredRules.Count == 0 ? 1 : StoredRules.Max(x => x.Id) + 1 } : r;
        var i = StoredRules.FindIndex(x => x.Id == saved.Id);
        if (i >= 0) StoredRules[i] = saved; else StoredRules.Add(saved);
        return Task.FromResult(Yes);
    }
    public Task<Result<bool>> DeleteRuleAsync(long id) { DeletedRuleId = id; StoredRules.RemoveAll(x => x.Id == id); return Task.FromResult(Yes); }

    public Task<Result<SettingsInfo>> GetSettingsAsync() => Task.FromResult(Result<SettingsInfo>.Success(new(120, 600, null, true, 30)));
    public Task<Result<bool>> SetDurationAsync(int m, bool a) => Task.FromResult(Yes);
    public Task<Result<bool>> SetMaxAsync(int m) => Task.FromResult(Yes);
    public Task<Result<bool>> SetExternalLogPathAsync(string p) => Task.FromResult(Yes);
    public Task<Result<bool>> SetTimeZoneAsync(string id) => Task.FromResult(Yes);
    public Task<Result<bool>> ChangeUninstallPasswordAsync(string? c, string? a, string n) => Task.FromResult(Yes);

    public List<DeviceEventRow> DeviceEvents { get; } = new();
    public Task<Result<List<DeviceEventRow>>> QueryDeviceEventsAsync(int limit) => Task.FromResult(Result<List<DeviceEventRow>>.Success(DeviceEvents.ToList()));
    public List<AuditRow> AuditRows { get; } = new();
    public Task<Result<List<AuditRow>>> QueryAuditAsync(int l) => Task.FromResult(Result<List<AuditRow>>.Success(AuditRows.ToList()));
    public Task<Result<VerifyInfo>> VerifyAuditAsync() => Task.FromResult(Result<VerifyInfo>.Success(new(true, null, null, null, null, 3)));
    public List<DeviceLogRow> LogRows { get; } = new();
    public List<NetBlockRow> NetRows { get; } = new();
    public bool? NetLogWindowsSaved;
    public string? LastNetKind;
    public NetCaptureStatusInfo CaptureInfo { get; set; } = new("running", "", 2, 0, null);
    public Task<Result<List<NetBlockRow>>> QueryNetBlocksAsync(DateTime? f, DateTime? t, int l, string kind = "all") { LastNetKind = kind; return Task.FromResult(Result<List<NetBlockRow>>.Success(NetRows.ToList())); }
    public Task<Result<NetCaptureStatusInfo>> GetNetCaptureStatusAsync() => Task.FromResult(Result<NetCaptureStatusInfo>.Success(CaptureInfo));
    public Task<Result<bool>> SetNetLogWindowsTrafficAsync(bool enabled) { NetLogWindowsSaved = enabled; return Task.FromResult(Yes); }
    public Task<Result<List<DeviceLogRow>>> QueryDeviceLogAsync(DateTime? f, DateTime? t, int l) => Task.FromResult(Result<List<DeviceLogRow>>.Success(LogRows.ToList()));
    public int? RetentionSaved;
    public Task<Result<LogExportStartInfo>> StartLogExportAsync(string password, DateTime? fromUtc, DateTime? toUtc, bool includeHeartbeats) =>
        Task.FromResult(password == "right" ? Result<LogExportStartInfo>.Success(new("HEADER\n")) : Result<LogExportStartInfo>.Fail("The password is incorrect."));
    public Task<Result<LogExportPageInfo>> GetLogExportPageAsync(string section, long after) =>
        Task.FromResult(Result<LogExportPageInfo>.Success(new($"[{section}]\n", 1, 1, 0, true)));
    public Task<Result<LogExportFinishInfo>> FinishLogExportAsync(long auditRecords, long deviceRecords, long skippedHeartbeats) =>
        Task.FromResult(Result<LogExportFinishInfo>.Success(new("FOOTER\n")));
    public Task<Result<bool>> SetLogRetentionAsync(int days) { RetentionSaved = days; return Task.FromResult(Result<bool>.Success(true)); }
    public bool? StealthSaved { get; private set; }
    public Task<Result<bool>> SetStealthModeAsync(bool enabled) { StealthSaved = enabled; return Task.FromResult(Result<bool>.Success(true)); }
    public Task<Result<VerifyInfo>> VerifyDeviceLogAsync() => Task.FromResult(Result<VerifyInfo>.Success(new(false, null, 7, "Record content does not match its signature.", new(), 10)));
}

public class ShellTests
{
    private readonly Clock _clock = new();
    private readonly FakeService _svc;
    private readonly ShellViewModel _shell;

    public ShellTests()
    {
        _svc = new FakeService(_clock);
        _shell = new ShellViewModel(_svc, _clock);
    }

    private async Task SignIn(string role = "Admin")
    {
        _svc.Role = role;
        await _shell.InitializeAsync();
        _shell.Login.Username = "alice";
        _shell.Login.Password = "pw";
        await _shell.Login.SignInCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task First_run_shows_setup_then_login_after_it_completes()
    {
        _svc.NeedsSetup = true;
        await _shell.InitializeAsync();
        Assert.Equal(ShellState.Setup, _shell.State);

        _shell.Setup.Password = "Aaaa-bbbb-1234!"; _shell.Setup.ConfirmPassword = "different";
        _shell.Setup.UninstallPassword = _shell.Setup.ConfirmUninstallPassword = "Uninstall-9999!";
        await _shell.Setup.CompleteCommand.ExecuteAsync(null);
        Assert.Equal(ShellState.Setup, _shell.State);
        Assert.Contains("do not match", _shell.Setup.ErrorMessage);

        _shell.Setup.Password = _shell.Setup.ConfirmPassword = "Aaaa-bbbb-1234!";
        _shell.Setup.UninstallPassword = _shell.Setup.ConfirmUninstallPassword = "Aaaa-bbbb-1234!";
        await _shell.Setup.CompleteCommand.ExecuteAsync(null);
        Assert.Contains("different", _shell.Setup.ErrorMessage);

        _shell.Setup.UninstallPassword = _shell.Setup.ConfirmUninstallPassword = "Uninstall-9999!";
        await _shell.Setup.CompleteCommand.ExecuteAsync(null);
        // the recovery key is shown once and the admin must confirm before moving on
        Assert.Equal(ShellState.Setup, _shell.State);
        Assert.True(_shell.Setup.ShowRecoveryKey);
        Assert.Equal("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH", _shell.Setup.RecoveryKey);
        await _shell.Setup.AcknowledgeRecoveryCommand.ExecuteAsync(null);
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Null(_shell.Setup.RecoveryKey);
        Assert.Equal("Uninstall-9999!", _svc.SetupArgs!.Value.Item4);
        Assert.Equal("", _shell.Setup.Password); // secrets wiped
    }

    [Fact]
    public async Task Nothing_but_login_is_available_before_signing_in()
    {
        await _shell.InitializeAsync();
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Empty(_shell.NavItems);
        Assert.Null(_shell.Dashboard);
        Assert.Contains("blocked", _shell.Login.UsbStateText);
    }

    [Fact]
    public async Task Service_down_is_reported_not_crashed()
    {
        _svc.Unreachable = true;
        await _shell.InitializeAsync();
        Assert.Equal(ShellState.ServiceUnavailable, _shell.State);
        Assert.Contains("not reachable", _shell.Notice);
    }

    [Fact]
    public async Task Screen_follows_state_and_unavailable_service_is_retried_automatically()
    {
        _svc.Unreachable = true;
        await _shell.InitializeAsync();
        Assert.Same(_shell.Unavailable, _shell.Screen);

        _svc.Unreachable = false;
        _clock.Advance(TimeSpan.FromSeconds(11));
        await _shell.TickAsync();
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Same(_shell.Login, _shell.Screen);

        _shell.Login.Username = "a"; _shell.Login.Password = "pw";
        await _shell.Login.SignInCommand.ExecuteAsync(null);
        Assert.Same(_shell, _shell.Screen);
    }

    [Fact]
    public async Task Auto_block_warnings_reach_the_tray_notification()
    {
        var msgs = new List<string>();
        _shell.Notification += msgs.Add;
        _svc.IsBlocked = false; _svc.Expires = _clock.UtcNow.AddMinutes(30);
        await SignIn();
        _clock.Advance(TimeSpan.FromMinutes(21));
        _shell.NotifyActivity();
        await _shell.TickAsync();
        Assert.Single(msgs);
    }

    [Fact]
    public async Task Forgot_password_flow_uses_the_recovery_key_and_shows_the_replacement_once()
    {
        await _shell.InitializeAsync();
        _shell.Login.ForgotPasswordCommand.Execute(null);
        Assert.Equal(ShellState.Recovery, _shell.State);
        Assert.Same(_shell.Recovery, _shell.Screen);

        _shell.Recovery.Username = "admin"; _shell.Recovery.RecoveryKey = "WRONG";
        _shell.Recovery.NewPassword = _shell.Recovery.ConfirmPassword = "New-pass-1234!";
        await _shell.Recovery.ResetCommand.ExecuteAsync(null);
        Assert.Equal("The recovery key is not valid.", _shell.Recovery.ErrorMessage);
        Assert.False(_shell.Recovery.ShowNewKey);

        _shell.Recovery.RecoveryKey = "KEY";
        _shell.Recovery.NewPassword = _shell.Recovery.ConfirmPassword = "New-pass-1234!";
        await _shell.Recovery.ResetCommand.ExecuteAsync(null);
        Assert.True(_shell.Recovery.ShowNewKey);
        Assert.Equal("NEWK-NEWK", _shell.Recovery.NewRecoveryKey);
        await _shell.Recovery.DoneCommand.ExecuteAsync(null);
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Null(_shell.Recovery.NewRecoveryKey);
    }

    [Fact]
    public async Task Integrity_alert_shows_on_dashboard_and_admin_can_acknowledge_it()
    {
        _svc.IntegrityAlerting = true;
        await SignIn();
        await _shell.Dashboard!.LoadAsync();
        Assert.True(_shell.Dashboard.IntegrityAlert);

        var audit = new AuditViewModel(_svc);
        await audit.LoadAsync();
        Assert.True(audit.HasIntegrityAlert);
        await audit.AcknowledgeIntegrityCommand.ExecuteAsync(null);
        Assert.False(audit.HasIntegrityAlert);
        Assert.Equal("Integrity alert acknowledged.", audit.InfoMessage);
    }

    [Fact]
    public async Task Wrong_password_stays_on_login_clears_the_password_and_shows_the_error()
    {
        await _shell.InitializeAsync();
        _shell.Login.Username = "alice"; _shell.Login.Password = "nope";
        await _shell.Login.SignInCommand.ExecuteAsync(null);
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Equal("Invalid username or password.", _shell.Login.ErrorMessage);
        Assert.Equal("", _shell.Login.Password);
    }

    [Fact]
    public async Task Admin_sees_every_page_operator_only_dashboard_and_account()
    {
        await SignIn("Admin");
        Assert.Equal(ShellState.Main, _shell.State);
        Assert.Equal(["Dashboard", "Policy", "Users", "Device Rules", "Device Log", "Network Log", "Audit Log", "Settings", "My Account"], _shell.NavItems.Select(n => n.Title).ToArray());

        await _shell.LogoutAsync();
        await SignIn("Operator");
        // Operators can unblock USB, so they get the Policy page (with just that control).
        Assert.Equal(["Dashboard", "Policy", "My Account"], _shell.NavItems.Select(n => n.Title).ToArray());
        Assert.Null(_shell.DeviceLog);
        Assert.Null(_shell.Rules);
    }

    [Fact]
    public async Task Logout_calls_the_service_clears_everything_and_returns_to_login()
    {
        await SignIn();
        await _shell.LogoutAsync();
        Assert.Equal(1, _svc.LogoutCalls);
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Empty(_shell.NavItems);
        Assert.Null(_shell.CurrentUser);
        Assert.Equal("", _shell.Login.Username);
    }

    [Fact]
    public async Task Idle_timeout_signs_out_but_activity_postpones_it()
    {
        await SignIn();
        _clock.Advance(TimeSpan.FromMinutes(14));
        _shell.NotifyActivity();
        _clock.Advance(TimeSpan.FromMinutes(14));
        await _shell.TickAsync();
        Assert.Equal(ShellState.Main, _shell.State);

        _clock.Advance(TimeSpan.FromMinutes(2));
        await _shell.TickAsync();
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Contains("inactivity", _shell.Notice);
        Assert.Equal(1, _svc.LogoutCalls);
    }

    [Fact]
    public async Task Windows_lock_signs_out()
    {
        await SignIn();
        await _shell.OnSessionLockedAsync();
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Contains("locked", _shell.Notice);
    }

    [Fact]
    public async Task Service_side_session_end_returns_to_login_without_another_logout_call()
    {
        await SignIn();
        _svc.RaiseExpired();
        await Task.Yield();
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.Equal(0, _svc.LogoutCalls);
        Assert.Contains("session has ended", _shell.Notice);
    }

    [Fact]
    public async Task Forced_password_change_blocks_main_ui_then_requires_a_fresh_login()
    {
        _svc.MustChange = true;
        await SignIn("Operator");
        Assert.Equal(ShellState.ChangePassword, _shell.State);
        Assert.Empty(_shell.NavItems);

        _shell.ForcedChange.Current = "pw"; _shell.ForcedChange.New = "New-pass-1234!"; _shell.ForcedChange.Confirm = "New-pass-1234!";
        await _shell.ForcedChange.ChangeCommand.ExecuteAsync(null);
        Assert.Equal(ShellState.Login, _shell.State);
        Assert.False(_svc.HasSession);
        Assert.Contains("Password changed", _shell.Notice);
    }

    [Fact]
    public async Task Change_password_validates_matching_and_reports_service_errors()
    {
        _svc.MustChange = true;
        await SignIn("Operator");
        _shell.ForcedChange.Current = "wrong"; _shell.ForcedChange.New = "New-pass-1234!"; _shell.ForcedChange.Confirm = "other";
        await _shell.ForcedChange.ChangeCommand.ExecuteAsync(null);
        Assert.Contains("do not match", _shell.ForcedChange.ErrorMessage);

        _shell.ForcedChange.Current = "wrong"; _shell.ForcedChange.New = "New-pass-1234!"; _shell.ForcedChange.Confirm = "New-pass-1234!";
        await _shell.ForcedChange.ChangeCommand.ExecuteAsync(null);
        Assert.Equal("Current password is incorrect.", _shell.ForcedChange.ErrorMessage);
        Assert.Equal(ShellState.ChangePassword, _shell.State);
    }

    [Fact]
    public async Task Device_log_row_can_seed_a_rule_and_navigates_to_rules()
    {
        _svc.LogRows.Add(new DeviceLogRow(5, _clock.UtcNow, "device.connected",
            "{\"vendorId\":\"0951\",\"productId\":\"1666\",\"serial\":\"S1\"}"));
        _svc.LogRows.Add(new DeviceLogRow(6, _clock.UtcNow, "heartbeat", "{}"));
        await SignIn();
        var log = _shell.DeviceLog!;
        await log.LoadAsync();
        Assert.Equal(2, log.Rows.Count);

        log.SelectedRow = log.Rows[1];
        log.CreateRuleFromSelectedCommand.Execute(null);
        Assert.Contains("not a device event", log.ErrorMessage);

        log.SelectedRow = log.Rows[0];
        log.CreateRuleFromSelectedCommand.Execute(null);
        Assert.Equal("Device Rules", _shell.SelectedNav!.Title);
        Assert.Equal("Serial", _shell.Rules!.MatchType);
        Assert.Equal("0951:1666:S1", _shell.Rules.Value);
    }

    [Fact]
    public async Task Device_log_filter_and_verify_failure_message()
    {
        _svc.LogRows.Add(new DeviceLogRow(1, _clock.UtcNow, "device.connected", "{\"name\":\"SanDisk\"}"));
        _svc.LogRows.Add(new DeviceLogRow(2, _clock.UtcNow, "heartbeat", "{}"));
        await SignIn();
        var log = _shell.DeviceLog!;
        await log.LoadAsync();
        log.Filter = "sandisk";
        Assert.Single(log.Rows);
        await log.VerifyCommand.ExecuteAsync(null);
        Assert.Contains("INTEGRITY FAILURE at record 7", log.VerifyText);
    }
}

public class DashboardTests
{
    private readonly Clock _clock = new();
    private readonly FakeService _svc;
    private DashboardViewModel Make(string role)
    {
        var u = new UserInfo(1, "u", "U", role, true, false, null, null);
        return new DashboardViewModel(_svc, _clock, u);
    }

    public DashboardTests() => _svc = new FakeService(_clock);

    [Fact]
    public async Task Unblock_requires_reauth_and_a_correct_password()
    {
        var d = Make("Operator");
        await d.LoadAsync();
        Assert.True(d.IsBlocked);
        Assert.Equal(120, d.SelectedMinutes);

        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Contains("Re-enter your password", d.ErrorMessage);

        d.ReauthPassword = "wrong";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Equal("Password is incorrect.", d.ErrorMessage);
        Assert.True(_svc.IsBlocked);
        Assert.Equal("", d.ReauthPassword);

        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.False(d.IsBlocked);
        Assert.Equal(120, _svc.LastUnblockMinutes);
        Assert.Contains("UNBLOCKED", d.StatusText);
        Assert.Equal("Blocks automatically in 02:00:00", d.CountdownText);
    }

    [Fact]
    public async Task Admin_can_unblock_until_reboot_and_the_dashboard_says_so()
    {
        var d = Make("Admin");
        await d.LoadAsync();
        Assert.True(d.CanUntilReboot);
        d.UntilReboot = true;
        Assert.False(d.MinutesEnabled);
        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);

        Assert.True(_svc.LastUntilReboot);
        Assert.Null(_svc.LastUnblockMinutes);
        Assert.False(d.IsBlocked);
        Assert.True(d.UntilRebootActive);
        Assert.Equal("Blocks again when this PC restarts", d.CountdownText);
        Assert.False(d.UntilReboot);   // the option does not stick for the next unblock
    }

    [Fact]
    public async Task Every_role_sees_device_activity_with_counters_and_a_working_filter()
    {
        var t = _clock.UtcNow;
        _svc.DeviceEvents.AddRange(
        [
            new DeviceEventRow(4, t, "Disconnected", "", "SanDisk Cruzer", "SN1", "Mass Storage", "0781", "5567", ""),
            new DeviceEventRow(3, t, "Connected", "Blocked", "SanDisk Cruzer", "SN1", "Mass Storage", "0781", "5567", "mass storage blocked globally"),
            new DeviceEventRow(2, t, "Connected", "Allowed", "USB Keyboard", "", "Human Interface (keyboard/mouse)", "046D", "C31C", "not mass storage"),
        ]);

        var d = Make("Viewer");   // not an Admin: the table is read-only for everyone
        await d.LoadAsync();

        Assert.Equal(3, d.Devices.Count);
        Assert.Equal(2, d.ConnectedTotal);
        Assert.Equal(1, d.DisconnectedTotal);
        Assert.Equal("—", d.Devices.Single(x => x.Device == "USB Keyboard").Serial);   // no serial reads as a dash
        Assert.Equal("—", d.Devices.First(x => x.Event == "Disconnected").Decision);

        d.SelectedDeviceFilter = "Blocked";
        Assert.Single(d.Devices);
        d.SelectedDeviceFilter = "Allowed";
        Assert.Equal("USB Keyboard", d.Devices.Single().Device);
        d.SelectedDeviceFilter = "Disconnected";
        Assert.Equal("Disconnected", d.Devices.Single().Event);
        d.SelectedDeviceFilter = "All events";
        Assert.Equal(3, d.Devices.Count);
    }

    [Fact]
    public async Task Operator_cannot_choose_until_reboot()
    {
        var d = Make("Operator");
        await d.LoadAsync();
        Assert.False(d.CanUntilReboot);
        d.UntilReboot = true;
        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Equal("Only an Admin can unblock until reboot.", d.ErrorMessage);
        Assert.True(_svc.IsBlocked);
    }

    [Fact]
    public async Task Admin_controls_the_internet_with_a_password_and_everyone_else_only_sees_it()
    {
        _svc.NetEnabled = true;

        var op = Make("Operator");
        await op.LoadAsync();
        Assert.True(op.ShowInternetTile);
        Assert.True(op.ShowInternetControls);                 // Operators control it too (password only until the IT code is set up)
        Assert.Equal("Blocked", op.InternetState);
        Assert.False(Make("Viewer").ShowInternetControls);    // Viewers only see it

        var d = Make("Admin");
        await d.LoadAsync();
        Assert.True(d.ShowInternetControls);
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.Contains("Re-enter your password", d.ErrorMessage);

        d.InternetReauthPassword = "wrong";
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.Equal("Password is incorrect.", d.ErrorMessage);
        Assert.True(_svc.NetBlocked);

        d.InternetReauthPassword = "pw";
        d.InternetMinutes = 45;
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.False(_svc.NetBlocked);
        Assert.Equal(45, _svc.LastNetMinutes);
        Assert.Equal("Allowed", d.InternetState);
        Assert.StartsWith("Blocks in 00:4", d.InternetCountdownText);

        await d.BlockInternetNowCommand.ExecuteAsync(null);
        Assert.True(_svc.NetBlocked);
        Assert.Equal("Blocked", d.InternetState);
    }

    private async Task<DashboardViewModel> OperatorWithItCode()
    {
        _svc.TotpProvisioned = true;
        _svc.TotpRequiredForUser = true;
        _svc.NetEnabled = true;
        var d = Make("Operator");
        await d.LoadAsync();
        return d;
    }

    [Fact]
    public async Task An_operator_must_type_the_it_code_with_their_password_and_a_wrong_one_unblocks_nothing()
    {
        var d = await OperatorWithItCode();
        Assert.True(d.TotpRequired);

        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);                       // no code typed
        Assert.Equal("Enter the 6-digit code from the IT Admin.", d.ErrorMessage);
        d.UsbCode = "12345";                                             // five digits
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Equal("Enter the 6-digit code from the IT Admin.", d.ErrorMessage);
        d.UsbCode = "12a456";                                            // not digits
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Equal("Enter the 6-digit code from the IT Admin.", d.ErrorMessage);
        Assert.True(_svc.IsBlocked);                                     // none of these even reached the service
        Assert.Null(_svc.LastCodeSent);

        d.UsbCode = "999999";
        await d.UnblockCommand.ExecuteAsync(null);                       // well-formed but wrong: the service says so
        Assert.Contains("wrong or has expired", d.ErrorMessage);
        Assert.True(_svc.IsBlocked);
        Assert.Equal("", d.UsbCode);                                     // the typed code and password are not kept on screen
        Assert.Equal("", d.ReauthPassword);

        d.ReauthPassword = "pw"; d.UsbCode = " 123456 ";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.False(d.IsBlocked);
        Assert.Equal("pw", _svc.LastPasswordSent);
        Assert.Equal("123456", _svc.LastCodeSent);                       // trimmed
    }

    [Fact]
    public async Task A_wrong_password_is_reported_even_with_a_good_code()
    {
        var d = await OperatorWithItCode();
        d.ReauthPassword = "nope"; d.UsbCode = "123456";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.Equal("Password is incorrect.", d.ErrorMessage);
        Assert.True(_svc.IsBlocked);
    }

    [Fact]
    public async Task Admins_are_never_asked_for_the_code_even_when_it_is_set_up()
    {
        _svc.TotpProvisioned = true;     // RequiredForYou stays false for an Admin
        var d = Make("Admin");
        await d.LoadAsync();
        Assert.False(d.TotpRequired);
        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.False(d.IsBlocked);
        Assert.Null(_svc.LastCodeSent);
    }

    [Fact]
    public async Task Operators_can_unblock_the_internet_with_the_code_for_the_configured_duration_but_never_until_reboot()
    {
        var d = await OperatorWithItCode();
        Assert.True(d.ShowInternetControls);
        Assert.False(d.CanUntilReboot);
        Assert.Equal(120, d.MaxInternetMinutes);                         // the configured duration, not the Admin maximum (600)

        d.InternetReauthPassword = "pw"; d.InternetCode = "123456"; d.InternetMinutes = 200;
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.Contains("between 5 and 120", d.ErrorMessage);
        Assert.True(_svc.NetBlocked);

        d.InternetUntilReboot = true; d.InternetReauthPassword = "pw"; d.InternetCode = "123456";
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.Equal("Only an Admin can unblock until reboot.", d.ErrorMessage);

        d.InternetUntilReboot = false; d.InternetMinutes = 45; d.InternetReauthPassword = "pw"; d.InternetCode = "123456";
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.False(_svc.NetBlocked);
        Assert.Equal(45, _svc.LastNetMinutes);
        Assert.Equal("123456", _svc.LastCodeSent);

        await d.BlockInternetNowCommand.ExecuteAsync(null);              // blocking again needs no code
        Assert.True(_svc.NetBlocked);
    }

    [Fact]
    public async Task An_operator_gets_internet_controls_with_or_without_the_it_code()
    {
        _svc.NetEnabled = true;
        var d = Make("Operator");
        await d.LoadAsync();
        Assert.True(d.CanControlInternet);
        Assert.True(d.ShowInternetControls);
        Assert.True(d.ShowInternetTile);

        _svc.TotpProvisioned = true; _svc.TotpRequiredForUser = true;
        await d.RefreshAsync();
        Assert.True(d.CanControlInternet);
        Assert.True(d.ShowInternetControls);
    }

    [Fact]
    public async Task Internet_until_reboot_and_the_off_state_are_shown_clearly()
    {
        var d = Make("Admin");
        await d.LoadAsync();
        Assert.Equal("Off", d.InternetState);               // not managed until switched on in Settings
        Assert.True(d.ShowInternetTile);                    // Admins can see it to discover it...
        Assert.False(d.ShowInternetControls);               // ...but cannot unblock something that is not managed
        Assert.False(Make("Viewer").ShowInternetTile);      // others do not see a tile for a feature that is off

        _svc.NetEnabled = true;
        await d.RefreshAsync();
        d.InternetUntilReboot = true;
        Assert.False(d.InternetMinutesEnabled);
        d.InternetReauthPassword = "pw";
        await d.UnblockInternetCommand.ExecuteAsync(null);
        Assert.True(_svc.NetUntilReboot);
        Assert.Null(_svc.LastNetMinutes);
        Assert.Equal("Blocks again at restart", d.InternetCountdownText);
        Assert.False(d.InternetUntilReboot);
    }

    [Fact]
    public async Task Viewer_cannot_change_state()
    {
        var d = Make("Viewer");
        await d.LoadAsync();
        Assert.False(d.CanChangeState);
        d.ReauthPassword = "pw";
        await d.UnblockCommand.ExecuteAsync(null);
        Assert.True(_svc.IsBlocked);
        await d.BlockNowCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task Selectable_duration_is_capped_by_role()
    {
        var op = Make("Operator"); await op.LoadAsync();
        Assert.Equal(120, op.MaxSelectableMinutes);
        var admin = Make("Admin"); await admin.LoadAsync();
        Assert.Equal(600, admin.MaxSelectableMinutes);

        op.SelectedMinutes = 121; op.ReauthPassword = "pw";
        await op.UnblockCommand.ExecuteAsync(null);
        Assert.Contains("between 5 and 120", op.ErrorMessage);
        Assert.True(_svc.IsBlocked);
    }

    [Fact]
    public async Task Countdown_ticks_down_and_warns_at_ten_minutes_and_one_minute_once_each()
    {
        var d = Make("Admin");
        var warnings = new List<string>();
        d.Warning += warnings.Add;
        _svc.IsBlocked = false;
        _svc.Expires = _clock.UtcNow.AddMinutes(12);
        await d.LoadAsync();
        Assert.Equal("Blocks automatically in 00:12:00", d.CountdownText);

        _clock.Advance(TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(1));
        await d.TickAsync(); await d.TickAsync();
        Assert.Single(warnings);
        Assert.Contains("10 minutes", warnings[0]);

        _clock.Advance(TimeSpan.FromMinutes(9));
        await d.TickAsync(); await d.TickAsync();
        Assert.Equal(2, warnings.Count);
        Assert.Contains("1 minute", warnings[1]);
    }

    [Fact]
    public async Task At_expiry_the_dashboard_rereads_state_and_shows_blocked()
    {
        var d = Make("Admin");
        _svc.IsBlocked = false;
        _svc.Expires = _clock.UtcNow.AddMinutes(1);
        await d.LoadAsync();

        _svc.IsBlocked = true; _svc.Expires = null; // the service auto-blocked
        _clock.Advance(TimeSpan.FromMinutes(1));
        await d.TickAsync();
        Assert.True(d.IsBlocked);
        Assert.Equal("", d.CountdownText);
    }

    [Fact]
    public async Task Status_is_polled_every_fifteen_seconds_not_every_tick()
    {
        var d = Make("Admin");
        await d.LoadAsync();
        var calls = _svc.StatusCalls;
        _clock.Advance(TimeSpan.FromSeconds(5)); await d.TickAsync();
        Assert.Equal(calls, _svc.StatusCalls);
        _clock.Advance(TimeSpan.FromSeconds(11)); await d.TickAsync();
        Assert.Equal(calls + 1, _svc.StatusCalls);
    }
}

public class AdminScreenTests
{
    private readonly FakeService _svc = new(new Clock());

    [Fact]
    public async Task Users_create_requires_fields_and_reloads()
    {
        var vm = new UsersViewModel(_svc);
        await vm.LoadAsync();
        Assert.Equal(2, vm.Users.Count);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.NotNull(vm.ErrorMessage);

        vm.NewUsername = "carol"; vm.NewPassword = vm.ConfirmNewPassword = "Temp-pass-1234!";
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.Equal(3, vm.Users.Count);
        Assert.Equal("", vm.NewPassword);
    }

    [Fact]
    public async Task Users_new_user_needs_matching_passwords_and_is_selected_afterwards()
    {
        var vm = new UsersViewModel(_svc);
        await vm.LoadAsync();
        vm.StartNewUserCommand.Execute(null);
        Assert.True(vm.ShowNew);

        vm.NewUsername = "carol"; vm.NewPassword = "Temp-pass-1234!"; vm.ConfirmNewPassword = "Other-pass-1234!";
        Assert.Equal("The passwords do not match.", vm.NewPasswordMismatch);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.Equal(2, vm.Users.Count);
        Assert.NotNull(vm.ErrorMessage);

        vm.ConfirmNewPassword = vm.NewPassword = "Temp-pass-1234!";
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.False(vm.ShowNew);
        Assert.True(vm.ShowEdit);
        Assert.Equal("carol", vm.SelectedUser?.Username);
        Assert.Contains("User created", vm.InfoMessage);
    }

    private PolicyViewModel MakePolicy(string role)
    {
        var u = new UserInfo(1, "u", "U", role, true, false, null, null);
        return new PolicyViewModel(_svc, new DashboardViewModel(_svc, new Clock(), u));
    }

    [Fact]
    public async Task Policy_timing_is_saved_and_the_dashboard_limits_are_refreshed()
    {
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        Assert.Equal(120, vm.DurationMinutes);
        Assert.Equal(600, vm.MaxMinutes);

        var statusCalls = _svc.StatusCalls;
        vm.DurationMinutes = 45;
        await vm.SaveDurationCommand.ExecuteAsync(null);
        Assert.Equal("USB auto-block duration saved.", vm.InfoMessage);
        Assert.True(_svc.StatusCalls > statusCalls);   // the shared Dashboard state was re-read

        await vm.SaveMaxCommand.ExecuteAsync(null);
        Assert.Equal("Maximum USB unblock duration saved.", vm.InfoMessage);
    }

    [Fact]
    public async Task An_operator_gets_the_unblock_controls_but_never_reads_admin_settings()
    {
        var vm = MakePolicy("Operator");
        Assert.False(vm.IsAdmin);
        await vm.LoadAsync();
        Assert.Equal(0, _svc.InternetSettingsReads);   // those calls are Admin-only on the service
        Assert.True(vm.Dashboard.CanChangeState);
        Assert.False(vm.Dashboard.CanUntilReboot);
        Assert.False(vm.Dashboard.ShowInternetControls);
        Assert.Null(vm.ErrorMessage);
    }

    [Fact]
    public async Task Unblocking_from_the_policy_page_uses_the_shared_dashboard_state()
    {
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        vm.Dashboard.ReauthPassword = "pw";
        await vm.Dashboard.UnblockCommand.ExecuteAsync(null);
        Assert.False(vm.Dashboard.IsBlocked);
        Assert.Contains("UNBLOCKED", vm.Dashboard.StatusText);
        Assert.Contains("USB storage unblocked", vm.Dashboard.InfoMessage);
    }

    [Fact]
    public async Task An_admin_sets_up_the_it_code_with_a_password_the_key_and_a_matching_code()
    {
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        Assert.False(vm.Dashboard.TotpProvisioned);

        await vm.SaveTotpCommand.ExecuteAsync(null);
        Assert.Contains("password", vm.ErrorMessage);
        vm.TotpPassword = "pw";
        await vm.SaveTotpCommand.ExecuteAsync(null);
        Assert.Contains("shared key", vm.ErrorMessage);
        vm.TotpSecret = "ABCD EFGH IJKL MNOP"; vm.TotpPassword = "pw";
        await vm.SaveTotpCommand.ExecuteAsync(null);
        Assert.Contains("6-digit", vm.ErrorMessage);
        Assert.False(_svc.TotpProvisioned);                              // nothing sent while the form is incomplete

        vm.TotpPassword = "pw"; vm.TotpCode = "000000";
        await vm.SaveTotpCommand.ExecuteAsync(null);
        Assert.Contains("does not match", vm.ErrorMessage);              // the service's message is shown
        Assert.False(_svc.TotpProvisioned);
        Assert.Equal("", vm.TotpPassword);                               // the password is never kept

        vm.TotpPassword = "pw"; vm.TotpCode = "123456"; vm.TotpPeriodSeconds = 300;
        await vm.SaveTotpCommand.ExecuteAsync(null);
        Assert.True(_svc.TotpProvisioned);
        Assert.Equal(("pw", "ABCD EFGH IJKL MNOP", 300, "123456"), _svc.ProvisionedWith);
        Assert.Contains("Operators now need it", vm.InfoMessage);
        Assert.Equal("", vm.TotpSecret);                                 // the key is not left on screen either
        Assert.Equal("", vm.TotpCode);
        Assert.True(vm.Dashboard.TotpProvisioned);                       // the shared status refreshed

        vm.TotpPassword = "pw";
        await vm.ClearTotpCommand.ExecuteAsync(null);
        Assert.False(_svc.TotpProvisioned);
        Assert.False(vm.Dashboard.TotpProvisioned);
    }

    [Fact]
    public async Task Removing_the_it_code_needs_the_password()
    {
        _svc.TotpProvisioned = true;
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        await vm.ClearTotpCommand.ExecuteAsync(null);
        Assert.Contains("password", vm.ErrorMessage);
        Assert.True(_svc.TotpProvisioned);
        vm.TotpPassword = "wrong";
        await vm.ClearTotpCommand.ExecuteAsync(null);
        Assert.Equal("Password is incorrect.", vm.ErrorMessage);
        Assert.True(_svc.TotpProvisioned);
    }

    [Theory]
    [InlineData("123456", true)]
    [InlineData("000000", true)]
    [InlineData("12345", false)]
    [InlineData("1234567", false)]
    [InlineData("12 456", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_six_digits_count_as_a_code(string? text, bool expected) =>
        Assert.Equal(expected, DashboardViewModel.LooksLikeCode(text));

    [Fact]
    public async Task Policy_load_save_and_validate_the_allowed_networks()
    {
        _svc.NetEnabled = true;
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        Assert.True(vm.InternetEnabled);
        Assert.Equal("10.0.0.0/8", vm.AllowedNetworks);
        Assert.Contains("127.0.0.0/8", vm.BuiltInNetworks);

        vm.AllowedNetworks = "10.0.0.0/8\nbanana";
        await vm.SaveNetworksCommand.ExecuteAsync(null);
        Assert.Contains("banana", vm.ErrorMessage);          // the service's message reaches the screen
        Assert.Equal("10.0.0.0/8", _svc.NetNetworks);        // and nothing was saved

        vm.AllowedNetworks = "10.0.0.0/8\n172.31.18.136";
        await vm.SaveNetworksCommand.ExecuteAsync(null);
        Assert.Null(vm.ErrorMessage);
        Assert.Equal("10.0.0.0/8\n172.31.18.136", _svc.NetNetworks);

        vm.ResetNetworksCommand.Execute(null);
        Assert.StartsWith("10.0.0.0/8", vm.AllowedNetworks);
        Assert.Contains("192.168.0.0/16", vm.AllowedNetworks);
    }

    [Fact]
    public async Task Turning_internet_control_on_from_policy_blocks_and_says_so()
    {
        var vm = MakePolicy("Admin");
        await vm.LoadAsync();
        Assert.False(vm.InternetEnabled);
        vm.InternetEnabled = true;
        await vm.SaveInternetEnabledCommand.ExecuteAsync(null);
        Assert.True(_svc.NetEnabled);
        Assert.True(_svc.NetBlocked);
        Assert.Contains("now blocked", vm.InfoMessage);
    }

    [Fact]
    public async Task Rules_prefill_without_serial_warns_it_matches_all_of_that_model()
    {
        var vm = new RulesViewModel(_svc);
        vm.PrefillFrom("0951", "1666", null);
        Assert.Equal("VendorProduct", vm.MatchType);
        Assert.Equal("0951:1666", vm.Value);
        Assert.Contains("no serial", vm.InfoMessage);

        vm.Action = "Allow";
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.Equal("Allow", _svc.SavedRule!.Action);
        Assert.Equal("0951:1666", _svc.SavedRule.Value);
    }

    [Fact]
    public async Task Settings_uninstall_password_change_validates_input_and_wipes_secrets()
    {
        var vm = new SettingsViewModel(_svc);
        await vm.LoadAsync();
        Assert.True(vm.UninstallPasswordSet);

        vm.NewUninstallPassword = "A"; vm.ConfirmUninstallPassword = "B";
        await vm.ChangeUninstallPasswordCommand.ExecuteAsync(null);
        Assert.Contains("do not match", vm.ErrorMessage);

        vm.ConfirmUninstallPassword = "A";
        await vm.ChangeUninstallPasswordCommand.ExecuteAsync(null);
        Assert.Contains("Enter the current uninstall password", vm.ErrorMessage);

        vm.CurrentUninstallPassword = "old";
        await vm.ChangeUninstallPasswordCommand.ExecuteAsync(null);
        Assert.Equal("Uninstall password changed.", vm.InfoMessage);
        Assert.Equal("", vm.NewUninstallPassword);
        Assert.Equal("", vm.CurrentUninstallPassword);
    }
}

public class RulesFormTests
{
    private readonly FakeService _svc = new(new Clock());

    [Fact]
    public async Task A_new_rule_is_checked_on_screen_before_it_reaches_the_service()
    {
        var vm = new RulesViewModel(_svc);
        await vm.LoadAsync();
        Assert.True(vm.HasNoRules);
        Assert.Equal("New rule", vm.FormTitle);
        Assert.Equal("Add rule", vm.SaveText);

        await vm.SaveCommand.ExecuteAsync(null);                       // no name
        Assert.Contains("name", vm.ErrorMessage);
        vm.Name = "Block Kingston";
        await vm.SaveCommand.ExecuteAsync(null);                       // no value
        Assert.Contains("Enter what to match", vm.ErrorMessage);
        Assert.Contains("0951:1666", vm.ErrorMessage);                 // the example for the chosen match type is in the message

        vm.Value = "zz:12";
        Assert.NotEqual("", vm.ValueError);                            // shown live, while typing
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.Equal(0, _svc.RuleSaveCalls);                           // the service was never bothered

        vm.Value = " 0951:1666 ";
        Assert.Equal("", vm.ValueError);
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.Equal(1, _svc.RuleSaveCalls);
        Assert.Equal("0951:1666", _svc.SavedRule!.Value);              // trimmed
        Assert.Equal("Rule added and applied.", vm.InfoMessage);
        Assert.Single(vm.Rules);
        Assert.Equal("", vm.Name);                                     // clean form, ready for the next one
        Assert.False(vm.HasNoRules);
    }

    [Fact]
    public async Task Picking_a_rule_opens_it_for_editing_and_saving_keeps_it_open()
    {
        _svc.StoredRules.Add(new RuleInfo(7, "Finance key", true, "Allow", "Serial", "0951:1666:ABC", "Always", "ticket 4471"));
        var vm = new RulesViewModel(_svc);
        await vm.LoadAsync();

        vm.SelectedRule = vm.Rules[0];
        Assert.True(vm.IsEditing);
        Assert.Equal("Edit rule", vm.FormTitle);
        Assert.Equal("Save changes", vm.SaveText);
        Assert.Equal("Serial", vm.MatchType);
        Assert.Equal("ticket 4471", vm.Note);

        vm.Name = "Finance key (renamed)";
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.Equal(7, _svc.SavedRule!.Id);                           // an update, not a new rule
        Assert.Single(_svc.StoredRules);
        Assert.Equal("Changes saved and applied.", vm.InfoMessage);
        Assert.Equal(7, vm.SelectedRule?.Id);                          // still open so the result is visible
        Assert.Equal("Finance key (renamed)", vm.SelectedRule!.Name);
    }

    [Fact]
    public async Task Deleting_needs_a_second_click_and_can_be_cancelled()
    {
        _svc.StoredRules.Add(new RuleInfo(3, "Old", true, "Block", "VendorId", "0781", "Always", null));
        var vm = new RulesViewModel(_svc);
        await vm.LoadAsync();
        vm.SelectedRule = vm.Rules[0];

        vm.DeleteCommand.Execute(null);
        Assert.True(vm.ConfirmingDelete);
        Assert.Null(_svc.DeletedRuleId);                               // nothing deleted by the first click

        vm.CancelDeleteCommand.Execute(null);
        Assert.False(vm.ConfirmingDelete);
        Assert.Single(_svc.StoredRules);

        vm.DeleteCommand.Execute(null);
        await vm.ConfirmDeleteCommand.ExecuteAsync(null);
        Assert.Equal(3, _svc.DeletedRuleId);
        Assert.Empty(vm.Rules);
        Assert.True(vm.HasNoRules);
        Assert.False(vm.IsEditing);
        Assert.Equal("Rule deleted.", vm.InfoMessage);
    }

    [Fact]
    public async Task Choosing_another_rule_cancels_a_pending_delete()
    {
        _svc.StoredRules.Add(new RuleInfo(1, "A", true, "Block", "VendorId", "0781", "Always", null));
        _svc.StoredRules.Add(new RuleInfo(2, "B", true, "Block", "VendorId", "0951", "Always", null));
        var vm = new RulesViewModel(_svc);
        await vm.LoadAsync();
        vm.SelectedRule = vm.Rules[0];
        vm.DeleteCommand.Execute(null);
        vm.SelectedRule = vm.Rules[1];
        Assert.False(vm.ConfirmingDelete);                             // the confirmation must not carry over to a different rule
    }

    [Fact]
    public void The_form_explains_what_to_type_for_each_match_type_and_offers_class_shortcuts()
    {
        var vm = new RulesViewModel(_svc);
        vm.MatchType = "DeviceClass";
        Assert.True(vm.ShowClassPicks);
        Assert.Equal("08", vm.ValueExample);
        vm.PickValueCommand.Execute("03");
        Assert.Equal("03", vm.Value);
        Assert.Equal("", vm.ValueError);

        vm.MatchType = "Serial";
        Assert.False(vm.ShowClassPicks);
        Assert.Contains("SERIAL", vm.ValueHint);
        Assert.NotEqual("", vm.ValueError);                            // "03" is not a serial rule value
    }

    [Theory]
    [InlineData("Block", "DeviceClass", "8", "Always", true, "Block Mass Storage devices (class 08), at all times.")]
    [InlineData("Allow", "Serial", "0951:1666:ABC", "OnlyWhenLocked", true, "Allow the device 0951:1666:ABC, only while USB storage is blocked.")]
    [InlineData("Block", "VendorId", "781", "Always", false, "Block all devices from vendor 0781, at all times. (This rule is switched off.)")]
    public void The_summary_says_in_plain_words_what_the_rule_will_do(string action, string match, string value, string scope, bool on, string expected)
    {
        var vm = new RulesViewModel(_svc) { Action = action, MatchType = match, Value = value, Scope = scope, Enabled = on };
        Assert.Equal(expected, vm.Summary);
    }
}

public class BlockAlertTests
{
    private readonly Clock _clock = new();
    private readonly FakeService _svc;
    private readonly ShellViewModel _shell;
    private readonly List<IReadOnlyList<BlockAlertInfo>> _raised = new();

    public BlockAlertTests()
    {
        _svc = new FakeService(_clock);
        _shell = new ShellViewModel(_svc, _clock);
        _shell.DeviceBlocked += a => _raised.Add(a);
    }

    private async Task Tick(int seconds = 3) { _clock.Advance(TimeSpan.FromSeconds(seconds)); await _shell.TickAsync(); }

    [Fact]
    public async Task Nothing_old_is_replayed_when_the_app_starts_and_a_new_block_is_announced_once()
    {
        _svc.Block("Old stick");                       // blocked before the app was running
        await _shell.InitializeAsync();                // sign-in screen: nobody is signed in
        await Tick();
        Assert.Empty(_raised);                         // the first contact only learns where the service is
        Assert.Equal(-1, _svc.AlertCursorSeen);

        _svc.Block("SanDisk Cruzer Blade");
        await Tick();
        var alert = Assert.Single(Assert.Single(_raised));
        Assert.Equal("SanDisk Cruzer Blade", alert.Name);                // works on the sign-in screen: no session needed

        await Tick();                                  // nothing new: not announced again
        Assert.Single(_raised);
    }

    [Fact]
    public async Task A_new_internet_block_notice_becomes_one_windows_notification_and_old_ones_are_not_replayed()
    {
        var shown = new List<string>();
        _shell.Notification += shown.Add;
        _svc.NetNotices.Add(new NetNoticeInfo(1, _clock.UtcNow, "old"));        // before the app was running
        await _shell.InitializeAsync();
        await Tick();
        Assert.Empty(shown);                                                    // the first contact only learns where the service is

        _svc.NetNotices.Add(new NetNoticeInfo(2, _clock.UtcNow, "The internet is now blocked."));
        await Tick();
        Assert.Equal(["The internet is now blocked."], shown);

        await Tick();                                                           // nothing new: not shown again
        Assert.Single(shown);
    }

    [Fact]
    public async Task Several_blocks_between_two_checks_arrive_together_so_the_popup_can_show_them_as_one()
    {
        await _shell.InitializeAsync();
        await Tick();
        _svc.Block("A"); _svc.Block("B"); _svc.Block("C");
        await Tick();
        Assert.Equal(["A", "B", "C"], Assert.Single(_raised).Select(a => a.Name));
    }

    [Fact]
    public async Task The_service_is_asked_only_every_few_seconds_not_every_tick()
    {
        await _shell.InitializeAsync();
        await Tick(seconds: 3);
        var polls = _svc.AlertPolls;
        await Tick(seconds: 1); await Tick(seconds: 1);
        Assert.Equal(polls, _svc.AlertPolls);
        await Tick(seconds: 1);
        Assert.Equal(polls + 1, _svc.AlertPolls);
    }

    [Fact]
    public async Task A_restarted_service_starts_its_ids_again_and_nothing_is_replayed_or_missed_afterwards()
    {
        await _shell.InitializeAsync();
        await Tick();
        _svc.Block("one"); _svc.Block("two"); _svc.Block("three");
        await Tick();
        Assert.Single(_raised);

        _svc.BlockAlerts.Clear();                      // the service restarted: ids begin at 1 again
        _svc.Block("after restart");
        await Tick();                                  // latest (1) is below what we had seen (3): resynchronise quietly
        Assert.Single(_raised);

        _svc.Block("really new");                      // id 2 is still not above... the cursor is now 1, so this one is announced
        await Tick();
        Assert.Equal(2, _raised.Count);
        Assert.Equal("really new", _raised[1].Single().Name);
    }

    [Fact]
    public async Task A_failing_poll_is_ignored_and_does_not_lose_the_position()
    {
        await _shell.InitializeAsync();
        await Tick();
        _svc.AlertsFail = true;
        _svc.Block("during the outage");
        await Tick();
        Assert.Empty(_raised);
        _svc.AlertsFail = false;
        await Tick();                                  // back again: the block that happened meanwhile is still reported
        Assert.Equal("during the outage", Assert.Single(Assert.Single(_raised)).Name);
    }

    [Fact]
    public async Task While_the_service_cannot_be_reached_nothing_is_asked_and_it_resynchronises_afterwards()
    {
        _svc.Unreachable = true;
        await _shell.InitializeAsync();                // ServiceUnavailable
        var polls = _svc.AlertPolls;
        await Tick(); await Tick();
        Assert.Equal(polls, _svc.AlertPolls);
    }

    [Fact]
    public void One_device_gets_a_clear_title_its_class_and_a_plain_reason()
    {
        var c = BlockAlertText.Format([new BlockAlertInfo(1, _clock.UtcNow, "SanDisk Cruzer Blade", "Mass Storage", "0781", "5567", "mass storage blocked globally")]);
        Assert.Equal("USB device blocked", c.Title);
        var line = Assert.Single(c.Lines);
        Assert.Equal("SanDisk Cruzer Blade", line.Name);
        Assert.Equal("Mass Storage · USB storage is blocked on this PC", line.Detail);
        Assert.False(c.HasMore);
    }

    [Fact]
    public void A_rule_is_named_in_the_reason_and_several_devices_are_summarised_newest_first()
    {
        var alerts = new[]
        {
            new BlockAlertInfo(1, _clock.UtcNow, "A", "Mass Storage", null, null, "mass storage blocked globally"),
            new BlockAlertInfo(2, _clock.UtcNow, "B", "Printer", null, null, "rule 'Old printer'"),
            new BlockAlertInfo(3, _clock.UtcNow, "C", "Mass Storage", null, null, "mass storage blocked globally"),
            new BlockAlertInfo(4, _clock.UtcNow, "D", "Hub", null, null, "something else"),
            new BlockAlertInfo(5, _clock.UtcNow, "E", "Mass Storage", null, null, ""),
        };
        var c = BlockAlertText.Format(alerts);
        Assert.Equal("5 USB devices blocked", c.Title);
        Assert.Equal(["E", "D", "C"], c.Lines.Select(l => l.Name));      // newest first, three of them
        Assert.Equal(2, c.More);
        Assert.True(c.HasMore);
        Assert.Equal("+ 2 more", c.MoreText);
        Assert.Equal("Hub · Something else", c.Lines[1].Detail);
        Assert.Equal("Mass Storage · Blocked by SAMP", c.Lines[0].Detail);   // no reason recorded
        Assert.Equal("Printer · Blocked by rule “Old printer”", BlockAlertText.Format([alerts[1]]).Lines[0].Detail);
    }
}

public class StartupOptionsTests
{
    private static string Payload(params (long Id, string Name)[] items) =>
        BlockAlertPayload.Encode(items.Select(i => new DeviceBlockAlert(i.Id, new DateTime(2026, 10, 31, 8, 0, 0, DateTimeKind.Utc), i.Name, "Mass Storage", null, null, "mass storage blocked globally")));

    [Fact]
    public void With_no_arguments_the_window_opens_as_before()
    {
        var o = StartupOptions.Parse([]);
        Assert.False(o.Tray);
        Assert.Empty(o.Alerts);
        Assert.False(StartupOptions.Parse(null).Tray);
    }

    [Theory]
    [InlineData("--tray")]
    [InlineData("--TRAY")]
    public void Tray_means_start_quietly(string arg) => Assert.True(StartupOptions.Parse([arg]).Tray);

    [Fact]
    public void The_service_can_start_the_app_quietly_with_the_blocked_devices()
    {
        var o = StartupOptions.Parse(["--tray", "--alert", Payload((4, "SanDisk 3.2Gen1"), (5, "Kingston"))]);
        Assert.True(o.Tray);
        Assert.Equal(["SanDisk 3.2Gen1", "Kingston"], o.Alerts.Select(a => a.Name));
        Assert.Equal(5, o.Alerts.Max(a => a.Id));
    }

    [Fact]
    public void A_damaged_or_unknown_argument_never_stops_the_app_from_starting()
    {
        var o = StartupOptions.Parse(["--alert", "!!!not a payload!!!", "--whatever", "--alert"]);
        Assert.Empty(o.Alerts);
        Assert.False(o.Tray);
    }
}

public class BlockAlertHandOverTests
{
    private readonly Clock _clock = new();
    private readonly FakeService _svc;
    private readonly ShellViewModel _shell;
    private readonly List<IReadOnlyList<BlockAlertInfo>> _raised = new();

    public BlockAlertHandOverTests()
    {
        _svc = new FakeService(_clock);
        _shell = new ShellViewModel(_svc, _clock);
        _shell.DeviceBlocked += a => _raised.Add(a);
    }

    [Fact]
    public async Task An_app_started_by_the_service_carries_on_from_the_last_alert_it_was_given_so_nothing_is_lost_or_repeated()
    {
        _svc.Block("The one the service started us for");      // id 1: shown straight from the command line
        _shell.ContinueAlertsFrom(1);
        _svc.Block("Blocked a moment later");                   // id 2: before the first poll of the new app

        await _shell.InitializeAsync();
        _clock.Advance(TimeSpan.FromSeconds(3));
        await _shell.TickAsync();

        Assert.Equal(1, _svc.AlertCursorSeen);                  // it asked "after 1", not "where are you?"
        Assert.Equal("Blocked a moment later", Assert.Single(Assert.Single(_raised)).Name);   // id 1 is not announced a second time
    }

    [Fact]
    public async Task Without_a_hand_over_the_first_poll_still_only_learns_where_the_service_is()
    {
        _svc.Block("Old");
        await _shell.InitializeAsync();
        _clock.Advance(TimeSpan.FromSeconds(3));
        await _shell.TickAsync();
        Assert.Empty(_raised);
        Assert.Equal(-1, _svc.AlertCursorSeen);
    }
}

public class DashboardHistoryWhoTests
{
    private readonly Clock _clock = new();
    private readonly FakeService _svc;

    public DashboardHistoryWhoTests() => _svc = new FakeService(_clock);

    [Fact]
    public async Task Recent_changes_name_the_user_for_usb_and_internet_and_call_automatic_actions_the_system()
    {
        var t = _clock.UtcNow;
        _svc.AuditRows.AddRange(
        [
            new AuditRow(5, t, null, "net.autoblock", "expired (the unblock was by bob (Operator))", "System"),
            new AuditRow(4, t, 2, "net.unblock", "30 min - by bob (Operator)", "bob"),
            new AuditRow(3, t, 99, "usb.block", "manual - by ghost (Operator)", "ghost"),     // an account the user list no longer has
            new AuditRow(2, t, 1, "usb.unblock", "30 min - by admin (Admin)", "admin"),
            new AuditRow(1, t, 1, "net.enabled", "internet is now blocked - by admin (Admin)", "admin"),
        ]);
        var d = new DashboardViewModel(_svc, _clock, new UserInfo(1, "admin", "Admin", "Admin", true, false, null, null));
        await d.LoadAsync();

        Assert.Equal(["System", "Bob", "ghost", "Admin", "Admin"], d.History.Select(h => h.Who));          // display name when the account exists, the logged name otherwise
        Assert.Equal(["Internet blocked automatically", "Internet unblocked", "USB blocked", "USB unblocked", "Internet control turned on"], d.History.Select(h => h.Change));
        Assert.Contains("by bob (Operator)", d.History[1].Details);
    }
}


public class RuleDontLogFormTests
{
    private readonly FakeService _svc = new(new Clock());

    [Fact]
    public async Task The_checkbox_is_saved_with_the_rule_and_comes_back_when_the_rule_is_opened()
    {
        var vm = new RulesViewModel(_svc);
        await vm.LoadAsync();
        Assert.False(vm.DontLog);                                  // off unless the Admin chooses it

        vm.Name = "Keyboards"; vm.MatchType = "DeviceClass"; vm.Value = "03"; vm.Action = "Allow"; vm.DontLog = true;
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.True(_svc.SavedRule!.DontLog);
        Assert.False(vm.DontLog);                                  // a clean form for the next rule

        vm.SelectedRule = vm.Rules.Single();
        Assert.True(vm.DontLog);                                   // reopened: the box is ticked as saved
        vm.DontLog = false;
        await vm.SaveCommand.ExecuteAsync(null);
        Assert.False(_svc.SavedRule!.DontLog);
    }

    [Fact]
    public void Starting_a_new_rule_clears_it_and_the_summary_says_what_it_means()
    {
        var vm = new RulesViewModel(_svc) { MatchType = "DeviceClass", Value = "03", Action = "Allow" };
        Assert.DoesNotContain("not written to the log", vm.Summary);
        vm.DontLog = true;
        Assert.Contains("Matching devices are not written to the log.", vm.Summary);
        vm.NewRuleCommand.Execute(null);
        Assert.False(vm.DontLog);
    }

    [Theory]
    [InlineData("Always", false, "")]
    [InlineData("Always", true, "Not logged")]
    [InlineData("OnlyWhenLocked", false, "While USB is blocked")]
    [InlineData("OnlyWhenLocked", true, "While USB is blocked · Not logged")]
    public void The_rules_list_shows_a_second_line_only_when_there_is_something_to_say(string scope, bool dontLog, string expected) =>
        Assert.Equal(expected, new RuleInfo(1, "r", true, "Allow", "VendorId", "046D", scope, null, dontLog).Subtitle);
}


public class LogExportViewModelTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("samp-export").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static SettingsViewModel Vm(FakeService svc) => new(svc);

    [Fact]
    public async Task Export_writes_header_both_sections_and_footer_to_the_chosen_file()
    {
        var svc = new FakeService(new Clock());
        var vm = Vm(svc);
        vm.ExportPath = Path.Combine(_dir, "out.txt");
        vm.ExportPassword = "right";
        await vm.ExportLogsCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal("HEADER\n[audit]\n[device]\nFOOTER\n", File.ReadAllText(vm.ExportPath).Replace("\r\n", "\n"));
        Assert.Contains("NOT encrypted", vm.InfoMessage);
        Assert.Equal("", vm.ExportPassword);   // never kept around after use
    }

    [Fact]
    public async Task A_wrong_password_writes_no_file_and_shows_the_service_message()
    {
        var vm = Vm(new FakeService(new Clock()));
        vm.ExportPath = Path.Combine(_dir, "out.txt");
        vm.ExportPassword = "wrong";
        await vm.ExportLogsCommand.ExecuteAsync(null);

        Assert.Equal("The password is incorrect.", vm.ErrorMessage);
        Assert.False(File.Exists(vm.ExportPath));
    }

    [Fact]
    public async Task Missing_path_password_or_a_backwards_date_range_is_caught_before_calling_the_service()
    {
        var vm = Vm(new FakeService(new Clock()));
        await vm.ExportLogsCommand.ExecuteAsync(null);
        Assert.Contains("Choose where", vm.ErrorMessage);

        vm.ExportPath = Path.Combine(_dir, "o.txt");
        await vm.ExportLogsCommand.ExecuteAsync(null);
        Assert.Contains("password", vm.ErrorMessage);

        vm.ExportPassword = "right";
        vm.ExportFrom = new DateTime(2026, 5, 2);
        vm.ExportTo = new DateTime(2026, 5, 1);
        await vm.ExportLogsCommand.ExecuteAsync(null);
        Assert.Contains("before", vm.ErrorMessage);
        Assert.False(File.Exists(vm.ExportPath));
    }

    [Fact]
    public async Task An_unwritable_path_reports_an_error_instead_of_crashing()
    {
        var vm = Vm(new FakeService(new Clock()));
        vm.ExportPath = Path.Combine(_dir, "no-such-folder", "out.txt");
        vm.ExportPassword = "right";
        await vm.ExportLogsCommand.ExecuteAsync(null);
        Assert.Contains("export failed", vm.ErrorMessage);
    }

    [Theory]
    [InlineData(3, false)]
    [InlineData(4000, false)]
    [InlineData(60, true)]
    public async Task Retention_is_checked_before_it_is_saved(int days, bool saved)
    {
        var svc = new FakeService(new Clock());
        var vm = Vm(svc);
        vm.RetentionDaysInput = days;
        await vm.SaveRetentionCommand.ExecuteAsync(null);
        Assert.Equal(saved ? days : null, svc.RetentionSaved);
        Assert.Equal(saved, vm.ErrorMessage == null);
    }
}

public class NetworkLogViewModelTests
{
    private static NetBlockRow Row(string process, string ip, string host = "", int port = 443, int count = 1) =>
        new(1, new DateTime(2026, 1, 1, 8, 0, 0, DateTimeKind.Utc), process, @"C:pps\" + process, 10, ip, port, "TCP", host, count, false);

    [Fact]
    public async Task The_page_lists_what_the_service_returns_and_filters_by_program_address_or_host()
    {
        var svc = new FakeService(new Clock());
        svc.NetRows.Add(Row("chrome.exe", "142.250.1.1", "www.google.com"));
        svc.NetRows.Add(Row("curl.exe", "93.184.216.34", "example.com", 80));
        var vm = new NetworkLogViewModel(svc);
        await vm.LoadAsync();
        Assert.Equal(2, vm.Rows.Count);

        vm.Filter = "google";
        Assert.Single(vm.Rows);
        vm.Filter = "93.184";
        Assert.Equal("curl.exe", vm.Rows[0].Process);
        vm.Filter = "80";
        Assert.Equal("curl.exe", vm.Rows[0].Process);
        vm.Filter = "";
        Assert.Equal(2, vm.Rows.Count);
    }

    [Fact]
    public async Task The_Show_selector_asks_the_service_for_allowed_or_blocked_rows()
    {
        var svc = new FakeService(new Clock());
        var vm = new NetworkLogViewModel(svc);
        await vm.LoadAsync();
        Assert.Equal("all", svc.LastNetKind);

        vm.View = "Blocked";
        await Task.Delay(50);
        Assert.Equal("blocked", svc.LastNetKind);
        vm.View = "Allowed";
        await Task.Delay(50);
        Assert.Equal("allowed", svc.LastNetKind);
    }

    [Theory]
    [InlineData("running", "Packet capture is running on 2 adapter(s).")]
    [InlineData("npcap-missing", "Packet capture is OFF: Npcap is not installed")]
    [InlineData("starting", "Packet capture is starting.")]
    [InlineData("error", "Packet capture is not working")]
    public async Task The_page_says_what_the_packet_capture_is_doing(string state, string expected)
    {
        var svc = new FakeService(new Clock()) { CaptureInfo = new NetCaptureStatusInfo(state, "boom", 2, 0, null) };
        var vm = new NetworkLogViewModel(svc);
        await vm.LoadAsync();
        Assert.StartsWith(expected, vm.CaptureText);
    }

    [Fact]
    public void Byte_counts_are_shown_in_readable_units()
    {
        Assert.Equal("", NetBlockRow.Size(0));
        Assert.Equal("512 B", NetBlockRow.Size(512));
        Assert.Equal("1.5 KB", NetBlockRow.Size(1536));
        Assert.Equal("2 MB", NetBlockRow.Size(2 * 1024 * 1024));
        Assert.Equal("3.5 GB", NetBlockRow.Size(3584L * 1024 * 1024));
    }
}
