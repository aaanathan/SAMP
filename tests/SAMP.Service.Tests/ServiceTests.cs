using System.Text.Json;
using SAMP.Core;
using SAMP.Ipc;
using SAMP.Logging;
using SAMP.Security;
using SAMP.Service;
using SAMP.Usb;

namespace SAMP.Tests;

public sealed class ApiEnv : IDisposable
{
    public const string Pw = "Correct-Horse-9!";
    public const string UninstallPw = "Uninstall-Me-42!";
    public TestEnv E { get; } = new();
    public FakeBlocker Blocker { get; } = new();
    public FakeDevices Devices { get; } = new();
    public FakeNetBlocker NetBlocker { get; } = new();
    public TotpService Totp { get; }
    public BlockAlertBuffer Alerts { get; }
    public byte[] TotpSecret { get; } = SAMP.Security.Totp.NewSecret();
    public InternetAccessManager Internet { get; }
    public DeviceLog Log { get; }
    public UnblockManager Manager { get; }
    public SessionManager Sessions { get; }
    public ServiceApi Api { get; }
    public MonitorApi Monitor { get; }
    public LogMaintenance Maintenance { get; }
    public RecoveryKeyService Recovery { get; }
    public LoginThrottle Throttle { get; }
    public IntegrityMonitor Integrity { get; }
    public MaintenanceWindow Window { get; }
    public List<bool> RestrictionCalls { get; } = new();
    public string? LastRecoveryKey { get; private set; }

    public ApiEnv()
    {
        var logKey = new byte[32].Select((_, i) => (byte)(i + 7)).ToArray();
        Log = new DeviceLog(Path.Combine(E.Dir, "logs"), logKey, E.Clock, [new FileAnchorSink(Path.Combine(E.Dir, "anchors", "a.log"))]);
        var audit = new MirroringAuditLog(E.Audit, Log);
        var users = new UserService(E.Users, audit, E.Hasher, E.Policy, E.Clock);
        var uninstall = new UninstallPasswordService(E.Settings, audit, E.Hasher, E.Policy, E.Clock);
        Alerts = new BlockAlertBuffer(E.Clock);
        string? Describe(long id) => E.Users.GetById(id) is { } u ? $"{u.Username} ({u.Role})" : null;
        Manager = new UnblockManager(E.Sessions, E.Rules, Blocker, Devices, E.Settings, audit, E.Clock, notifier: Alerts, describeUser: Describe);
        var rules = new BlockRuleService(E.Rules, Manager, audit, E.Clock);
        Internet = new InternetAccessManager(new SAMP.Data.SqliteUnblockSessionStore(E.Db, SAMP.Data.SqliteUnblockSessionStore.InternetTable), NetBlocker, E.Settings, audit, E.Clock, describeUser: Describe);
        Totp = new TotpService(E.Settings, audit, E.Clock, b => b, b => b);
        Sessions = new SessionManager(E.Clock);
        Maintenance = new LogMaintenance(Log, E.Settings);
        Recovery = new RecoveryKeyService(E.Settings, users, audit, E.Hasher, E.Clock);
        Throttle = new LoginThrottle(E.Clock);
        Integrity = new IntegrityMonitor(Log, audit, E.Settings);
        Window = new MaintenanceWindow(E.Clock, r => RestrictionCalls.Add(r));
        Api = new ServiceApi(users, E.Users, Sessions, Manager, rules, uninstall, audit, Log, E.Settings, Maintenance, Recovery, Throttle, Integrity, Window, Internet, Totp, Alerts,
            new LogExportService(audit, Log, E.Clock, E.Settings, id => E.Users.GetById(id)?.Username, "TESTPC"));
        Monitor = new MonitorApi(Manager, Log, Alerts);
    }

    public IpcResponse Call(string cmd, string? token = null, object? args = null) =>
        Api.HandleAsync(new IpcRequest(cmd, token, args == null ? null : JsonSerializer.SerializeToElement(args, IpcJson.Options)), default).Result;

    public IpcResponse CallMonitor(string cmd, object? args = null) =>
        Monitor.HandleAsync(new IpcRequest(cmd, null, args == null ? null : JsonSerializer.SerializeToElement(args, IpcJson.Options)), default).Result;

    public void Setup()
    {
        var r = Call("setup.complete", args: new { username = "admin", displayName = "Admin", password = Pw, uninstallPassword = UninstallPw });
        Assert.True(r.Ok, r.Error);
        LastRecoveryKey = r.Data!.Value.GetProperty("recoveryKey").GetString();
    }

    public string Login(string user, string pw = Pw)
    {
        var r = Call("login", args: new { username = user, password = pw });
        Assert.True(r.Ok, r.Error);
        return r.Data!.Value.GetProperty("token").GetString()!;
    }

    public string AdminToken() { Setup(); return Login("admin"); }

    public string OperatorToken(string adminToken, string name = "oper")
    {
        Assert.True(Call("users.create", adminToken, new { username = name, displayName = "Op", password = Pw, role = "Operator", mustChangePassword = false }).Ok);
        return Login(name);
    }

    public void Dispose() { Log.Dispose(); E.Dispose(); }

    /// <summary>The code an authenticator app would show right now for the shared secret (5-minute period).</summary>
    public string CodeNow() => SAMP.Security.Totp.Code(TotpSecret, SAMP.Security.Totp.StepAt(E.Clock.UtcNow, 300));
    public string SecretText => SAMP.Security.Totp.ToBase32(TotpSecret);
    public object Pwd => new { password = Pw };
}

public class ServiceApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    [Fact]
    public void Setup_runs_once_and_requires_a_valid_uninstall_password()
    {
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        var weak = _a.Call("setup.complete", args: new { username = "admin", password = ApiEnv.Pw, uninstallPassword = "weak" });
        Assert.Equal("password_policy", weak.Code);

        _a.Setup();
        Assert.False(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        Assert.False(_a.Call("setup.complete", args: new { username = "evil", password = ApiEnv.Pw, uninstallPassword = ApiEnv.UninstallPw }).Ok);
    }

    [Fact]
    public void Nothing_works_without_a_session_except_the_public_commands()
    {
        _a.Setup();
        foreach (var cmd in new[] { "status", "unblock", "block", "users.list", "devicelog.query", "settings.get", "me" })
            Assert.Equal("unauthorized", _a.Call(cmd).Code);
        Assert.Equal("unauthorized", _a.Call("status", "forged-token").Code);
        Assert.True(_a.Call("status.public").Ok);
    }

    [Fact]
    public void Login_failures_return_typed_codes_and_lockout_applies()
    {
        _a.Setup();
        Assert.Equal("invalid_credentials", _a.Call("login", args: new { username = "admin", password = "nope" }).Code);
        Assert.Equal("invalid_credentials", _a.Call("login", args: new { username = "ghost", password = "nope" }).Code);
        for (var i = 0; i < 4; i++) _a.Call("login", args: new { username = "admin", password = "nope" });
        Assert.Equal("locked", _a.Call("login", args: new { username = "admin", password = ApiEnv.Pw }).Code);
    }

    [Fact]
    public void Logout_revokes_the_token_immediately()
    {
        var t = _a.AdminToken();
        Assert.True(_a.Call("status", t).Ok);
        Assert.True(_a.Call("logout", t).Ok);
        Assert.Equal("unauthorized", _a.Call("status", t).Code);
    }

    [Fact]
    public void Idle_timeout_ends_the_session()
    {
        var t = _a.AdminToken();
        _a.E.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal("unauthorized", _a.Call("status", t).Code);
    }

    [Fact]
    public void Operator_can_unblock_and_block_but_not_use_admin_commands_or_see_logs()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);

        Assert.True(_a.Call("unblock", op, _a.Pwd).Ok);
        Assert.False(_a.Blocker.Blocked);
        Assert.False(_a.Call("status", op).Data!.Value.GetProperty("isBlocked").GetBoolean());
        Assert.True(_a.Call("block", op).Ok);
        Assert.True(_a.Blocker.Blocked);

        foreach (var cmd in new[] { "users.list", "rules.list", "settings.get", "audit.query", "devicelog.query", "devicelog.verify", "audit.verify" })
            Assert.Equal("unauthorized", _a.Call(cmd, op).Code);
        Assert.Equal("unauthorized", _a.Call("uninstall.change", op, new { current = ApiEnv.UninstallPw, @new = "Another-Pass-88!" }).Code);
        Assert.Equal("unauthorized", _a.Call("settings.setDuration", op, new { minutes = 10 }).Code);
    }

    [Fact]
    public void Viewer_cannot_unblock()
    {
        var admin = _a.AdminToken();
        _a.Call("users.create", admin, new { username = "view", password = ApiEnv.Pw, role = "Viewer", mustChangePassword = false });
        var v = _a.Login("view");
        Assert.True(_a.Call("status", v).Ok);
        Assert.Equal("unauthorized", _a.Call("unblock", v).Code);
    }

    [Fact]
    public void Admin_reads_the_device_log_which_mirrors_audit_events_and_verifies()
    {
        var admin = _a.AdminToken();
        _a.Call("unblock", admin, new { minutes = 30, password = ApiEnv.Pw });
        var q = _a.Call("devicelog.query", admin, new { limit = 50 });
        Assert.True(q.Ok);
        Assert.Contains(q.Data!.Value.EnumerateArray(), r => r.GetProperty("payload").GetString()!.Contains("usb.unblock"));
        Assert.True(_a.Call("devicelog.verify", admin).Data!.Value.GetProperty("isValid").GetBoolean());
        Assert.True(_a.Call("audit.verify", admin).Data!.Value.GetProperty("isValid").GetBoolean());
    }

    [Fact]
    public void Disabling_a_user_kills_their_sessions()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);
        var id = _a.E.Users.GetByUsername("oper")!.Id;
        Assert.True(_a.Call("users.setActive", admin, new { userId = id, active = false }).Ok);
        Assert.Equal("unauthorized", _a.Call("status", op).Code);
    }

    [Fact]
    public void Must_change_password_blocks_everything_but_password_change()
    {
        var admin = _a.AdminToken();
        _a.Call("users.create", admin, new { username = "newbie", password = ApiEnv.Pw, role = "Operator" }); // mustChange defaults true
        var t = _a.Login("newbie");
        Assert.Equal("unauthorized", _a.Call("unblock", t).Code);
        Assert.True(_a.Call("password.change", t, new { current = ApiEnv.Pw, @new = "Brand-New-Pass-5!" }).Ok);
        // a password change revokes every session of that user: they must sign in again with the new password
        Assert.Equal("unauthorized", _a.Call("unblock", t).Code);
        var t2 = _a.Login("newbie", "Brand-New-Pass-5!");
        Assert.True(_a.Call("unblock", t2, new { password = "Brand-New-Pass-5!" }).Ok);
    }

    [Fact]
    public void Admin_changes_duration_and_it_is_used_for_the_next_window()
    {
        var admin = _a.AdminToken();
        Assert.Equal(120, _a.Call("settings.get", admin).Data!.Value.GetProperty("durationMinutes").GetInt32());
        Assert.True(_a.Call("settings.setDuration", admin, new { minutes = 45 }).Ok);
        var r = _a.Call("unblock", admin, _a.Pwd);
        var left = _a.Call("status", admin).Data!.Value.GetProperty("remainingSeconds").GetDouble();
        Assert.Equal(45 * 60, left, 1);
        Assert.Equal("invalid", _a.Call("settings.setDuration", admin, new { minutes = 3 }).Code);
    }

    [Fact]
    public void Rules_api_validates_and_applies_to_os_policy()
    {
        var admin = _a.AdminToken();
        var bad = _a.Call("rules.add", admin, new { name = "x", action = "Block", matchType = "VendorId", value = "zz" });
        Assert.Equal("invalid", bad.Code);
        var before = _a.Blocker.ApplyCount;
        Assert.True(_a.Call("rules.add", admin, new { name = "ban", action = "Block", matchType = "VendorId", value = "0951" }).Ok);
        Assert.True(_a.Blocker.ApplyCount > before);
        Assert.Single(_a.Call("rules.list", admin).Data!.Value.EnumerateArray());
    }

    [Fact]
    public void Uninstall_verify_is_public_but_locks_out_and_change_is_admin_only()
    {
        var admin = _a.AdminToken();
        Assert.Equal("Wrong", _a.Call("uninstall.verify", args: new { password = "x" }).Data!.Value.GetProperty("status").GetString());
        Assert.Equal("Ok", _a.Call("uninstall.verify", args: new { password = ApiEnv.UninstallPw }).Data!.Value.GetProperty("status").GetString());

        Assert.True(_a.Call("uninstall.change", admin, new { current = ApiEnv.UninstallPw, @new = "Another-Pass-88!" }).Ok);
        Assert.Equal("Ok", _a.Call("uninstall.verify", args: new { password = "Another-Pass-88!" }).Data!.Value.GetProperty("status").GetString());

        // forgot the uninstall password: Admin re-enters their login password instead
        Assert.True(_a.Call("uninstall.change", admin, new { adminPassword = ApiEnv.Pw, @new = ApiEnv.UninstallPw }).Ok);
        Assert.Equal("unauthorized", _a.Call("uninstall.change", admin, new { current = "wrong", @new = "Yet-Another-Pw-1!" }).Code);

        for (var i = 0; i < 3; i++) _a.Call("uninstall.verify", args: new { password = "bad" });
        Assert.Equal("Locked", _a.Call("uninstall.verify", args: new { password = ApiEnv.UninstallPw }).Data!.Value.GetProperty("status").GetString());
    }

    [Fact]
    public void External_log_path_must_be_absolute()
    {
        var admin = _a.AdminToken();
        Assert.Equal("invalid", _a.Call("settings.setExternalLogPath", admin, new { path = "relative/dir" }).Code);
        var abs = Path.Combine(_a.E.Dir, "ext");
        Assert.True(_a.Call("settings.setExternalLogPath", admin, new { path = abs }).Ok);
        Assert.Equal(abs, _a.Call("settings.get", admin).Data!.Value.GetProperty("externalLogPath").GetString());
    }

    [Fact]
    public void Responses_never_contain_password_hashes()
    {
        var admin = _a.AdminToken();
        var json = _a.Call("users.list", admin).Data!.Value.GetRawText();
        Assert.DoesNotContain("argon2", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("passwordHash", json, StringComparison.OrdinalIgnoreCase);
    }
}

public class MonitorApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private static object Stick(bool enabled = true) => new
    {
        device = new { instanceId = @"USB\VID_0951&PID_1666\S1", vendorId = "0951", productId = "1666", serial = "S1", classCode = "08", name = "Stick", massStorage = true, enabled },
        windowsUser = "PC\\alice",
    };

    [Fact]
    public void Mass_storage_arriving_while_blocked_is_disabled_and_logged_with_decision()
    {
        _a.Manager.Reconcile();
        var r = _a.CallMonitor("device.arrived", Stick());
        Assert.True(r.Ok, r.Error);
        Assert.Equal("Block", r.Data!.Value.GetProperty("decision").GetString());
        Assert.Contains(_a.Devices.Calls, c => c.Id.Contains("S1") && !c.Enabled);

        var rec = _a.Log.Query(null, null, 10).First(x => x.EventType == "device.connected");
        Assert.Contains("\"serial\":\"S1\"", rec.Payload);
        Assert.Contains("\"windowsUser\":\"PC\\\\alice\"", rec.Payload);
        Assert.Contains("\"insideUnblockSession\":false", rec.Payload);
    }

    [Fact]
    public void During_an_unblock_session_the_device_is_allowed_and_log_says_so()
    {
        var admin = _a.AdminToken();
        _a.Call("unblock", admin, _a.Pwd);
        var r = _a.CallMonitor("device.arrived", Stick());
        Assert.Equal("Allow", r.Data!.Value.GetProperty("decision").GetString());
        Assert.DoesNotContain(_a.Devices.Calls, c => !c.Enabled);
        Assert.Contains("\"insideUnblockSession\":true", _a.Log.Query(null, null, 1)[0].Payload);
    }

    [Fact]
    public void Removal_present_snapshot_and_unknown_commands()
    {
        Assert.True(_a.CallMonitor("device.removed", Stick()).Ok);
        Assert.True(_a.CallMonitor("device.present", Stick(enabled: false)).Ok);
        Assert.False(_a.CallMonitor("nope").Ok);
        Assert.False(_a.CallMonitor("device.arrived", new { }).Ok);
        Assert.True(_a.Log.Verify().IsValid);
    }
}

public class LogMaintenanceTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    [Fact]
    public void Replicates_closed_days_to_the_external_path_and_only_prunes_after_copy()
    {
        var ext = Path.Combine(_a.E.Dir, "ext");
        _a.E.Settings.Set(SettingKeys.ExternalLogPath, ext);
        _a.E.Clock.UtcNow = new DateTime(2026, 1, 1, 9, 0, 0, DateTimeKind.Utc);
        _a.Log.Append("old");
        _a.E.Clock.Advance(TimeSpan.FromDays(40));
        _a.Log.Append("recent");

        _a.Maintenance.Run();
        Assert.Single(Directory.GetFiles(ext, "*.db"));
        Assert.Single(_a.Log.Days()); // the old file was pruned only because the copy exists
        Assert.True(_a.Log.Verify().IsValid);
    }

    [Fact]
    public void Unreachable_external_path_does_not_stop_local_logging_and_keeps_old_files()
    {
        var blocker = Path.Combine(_a.E.Dir, "afile");
        File.WriteAllText(blocker, "x"); // a file where a directory is expected
        _a.E.Settings.Set(SettingKeys.ExternalLogPath, Path.Combine(blocker, "sub"));
        _a.E.Clock.UtcNow = new DateTime(2026, 1, 1, 9, 0, 0, DateTimeKind.Utc);
        _a.Log.Append("old");
        _a.E.Clock.Advance(TimeSpan.FromDays(40));
        _a.Log.Append("recent");

        _a.Maintenance.Run();
        Assert.Equal(2, _a.Log.Days().Count);
        Assert.Contains(_a.Log.Query(null, null, 20), r => r.EventType == "log.replicate_failed");
    }
}

public class PipeTests : IDisposable
{
    private readonly ApiEnv _a = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly string _name = "samp-test-" + Guid.NewGuid().ToString("N");
    private readonly Task _server;

    public PipeTests()
    {
        _server = new PipeServer(_name, _a.Api, PipeAccessMode.AuthenticatedUsers).RunAsync(_cts.Token);
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _server.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _a.Dispose();
    }

    [Fact]
    public async Task Full_round_trip_login_status_unblock_over_a_named_pipe()
    {
        _a.Setup();
        var c = new PipeClient(_name);
        var login = await c.SendAsync("login", null, new { username = "admin", password = ApiEnv.Pw });
        Assert.True(login.Ok, login.Error);
        var token = login.Data!.Value.GetProperty("token").GetString();

        var st = await c.SendAsync("status", token);
        Assert.True(st.Data!.Value.GetProperty("isBlocked").GetBoolean());
        Assert.True((await c.SendAsync("unblock", token, new { password = ApiEnv.Pw })).Ok);
        Assert.False((await c.SendAsync("status", token)).Data!.Value.GetProperty("isBlocked").GetBoolean());
        Assert.Equal("unauthorized", (await c.SendAsync("status", null)).Code);
    }

    [Fact]
    public async Task Malformed_input_gets_a_bad_request_and_the_server_keeps_working()
    {
        await using (var raw = new System.IO.Pipes.NamedPipeClientStream(".", _name, System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.Asynchronous))
        {
            await raw.ConnectAsync(5000);
            using var w = new StreamWriter(raw, leaveOpen: true) { AutoFlush = true };
            using var r = new StreamReader(raw, leaveOpen: true);
            await w.WriteLineAsync("this is not json");
            var line = await r.ReadLineAsync();
            Assert.Contains("bad_request", line);
        }
        Assert.True((await new PipeClient(_name).SendAsync("setup.status")).Ok);
    }
}

public class ClientContractTests : IDisposable
{
    private readonly ApiEnv _a = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly string _name = "samp-client-" + Guid.NewGuid().ToString("N");
    private readonly Task _server;
    private readonly SAMP.Client.PipeSampService _c;

    public ClientContractTests()
    {
        _server = new PipeServer(_name, _a.Api, PipeAccessMode.AuthenticatedUsers).RunAsync(_cts.Token);
        _c = new SAMP.Client.PipeSampService(new PipeClient(_name));
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _server.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _a.Dispose();
    }

    [Fact]
    public async Task Typed_client_works_end_to_end_against_the_real_service_api()
    {
        Assert.True((await _c.NeedsSetupAsync()).Value);
        var bad = await _c.SetupAsync("admin", "Admin", ApiEnv.Pw, "weak");
        Assert.False(bad.Ok);
        Assert.Equal("password_policy", bad.Code);
        Assert.True((await _c.SetupAsync("admin", "Admin", ApiEnv.Pw, ApiEnv.UninstallPw)).Ok);
        Assert.False((await _c.NeedsSetupAsync()).Value);

        var login = await _c.LoginAsync("admin", ApiEnv.Pw);
        Assert.True(login.Ok, login.Error);
        Assert.True(login.Value!.User.IsAdmin);
        Assert.True(_c.HasSession);

        Assert.True((await _c.VerifyPasswordAsync(ApiEnv.Pw)).Value);
        Assert.False((await _c.VerifyPasswordAsync("wrong")).Value);

        var st = await _c.GetStatusAsync();
        Assert.True(st.Value!.IsBlocked);
        Assert.Equal(120, st.Value.DurationMinutes);
        Assert.True((await _c.UnblockAsync(30)).Ok);
        var after = (await _c.GetStatusAsync()).Value!;
        Assert.False(after.IsBlocked);
        Assert.InRange(after.RemainingSeconds!.Value, 29 * 60, 30 * 60);
        Assert.True((await _c.BlockAsync()).Ok);

        var created = await _c.CreateUserAsync("oper", "Op", ApiEnv.Pw, "Operator", false);
        Assert.True(created.Ok, created.Error);
        Assert.Equal(2, (await _c.ListUsersAsync()).Value!.Count);

        Assert.True((await _c.SaveRuleAsync(new(0, "ban", true, "Block", "VendorId", "0951", "Always", null))).Ok);
        var rules = (await _c.ListRulesAsync()).Value!;
        Assert.Equal("VendorId", rules.Single().MatchType); // enums round-trip as names
        Assert.Equal("Block", rules.Single().Action);

        var settings = (await _c.GetSettingsAsync()).Value!;
        Assert.True(settings.UninstallPasswordSet);
        Assert.True((await _c.SetDurationAsync(45, false)).Ok);

        Assert.True((await _c.QueryAuditAsync(50)).Value!.Count > 0);
        Assert.True((await _c.VerifyAuditAsync()).Value!.IsValid);
        Assert.True((await _c.QueryDeviceLogAsync(null, null, 50)).Value!.Count > 0);
        Assert.True((await _c.VerifyDeviceLogAsync()).Value!.IsValid);

        Assert.True((await _c.LogoutAsync()).Ok);
        Assert.False(_c.HasSession);
    }

    [Fact]
    public async Task Insufficient_role_does_not_end_the_session_but_revocation_does()
    {
        _a.Setup();
        var adminToken = _a.Login("admin");
        _a.OperatorToken(adminToken);
        var expired = 0;
        _c.SessionExpired += () => expired++;

        Assert.True((await _c.LoginAsync("oper", ApiEnv.Pw)).Ok);
        var denied = await _c.ListUsersAsync();
        Assert.Equal("unauthorized", denied.Code);
        Assert.Equal(0, expired);
        Assert.True(_c.HasSession);

        _a.Sessions.RevokeAllForUser(_a.E.Users.GetByUsername("oper")!.Id);
        await _c.GetStatusAsync();
        Assert.Equal(1, expired);
        Assert.False(_c.HasSession);
    }

    [Fact]
    public async Task Unreachable_service_gives_a_friendly_error()
    {
        var down = new SAMP.Client.PipeSampService(new PipeClient("samp-does-not-exist", TimeSpan.FromMilliseconds(300)));
        var r = await down.NeedsSetupAsync();
        Assert.False(r.Ok);
        Assert.Equal("unreachable", r.Code);
    }
}

public class Phase4Tests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    [Fact]
    public void Setup_returns_a_recovery_key_and_recovery_reset_works_through_the_api()
    {
        _a.Setup();
        var key = _a.LastRecoveryKey!;
        Assert.Matches("^([A-Z2-7]{4}-){7}[A-Z2-7]{4}$", key);

        var bad = _a.Call("recovery.reset", args: new { recoveryKey = "AAAA-AAAA", username = "admin", newPassword = "Recovered-Pass-77!" });
        Assert.Equal("invalid_recovery_key", bad.Code);

        var ok = _a.Call("recovery.reset", args: new { recoveryKey = key, username = "admin", newPassword = "Recovered-Pass-77!" });
        Assert.True(ok.Ok, ok.Error);
        Assert.NotEqual(key, ok.Data!.Value.GetProperty("recoveryKey").GetString());
        Assert.Equal("invalid_credentials", _a.Call("login", args: new { username = "admin", password = ApiEnv.Pw }).Code);
        Assert.True(_a.Call("login", args: new { username = "admin", password = "Recovered-Pass-77!" }).Ok);
    }

    [Fact]
    public void Recovery_revokes_existing_sessions_of_that_admin()
    {
        var token = _a.AdminToken();
        _a.Call("recovery.reset", args: new { recoveryKey = _a.LastRecoveryKey, username = "admin", newPassword = "Recovered-Pass-77!" });
        Assert.Equal("unauthorized", _a.Call("status", token).Code);
    }

    [Fact]
    public void Global_login_throttle_stops_guessing_across_unknown_usernames_then_recovers()
    {
        _a.Setup();
        for (var i = 0; i < 10; i++)
            Assert.Equal("invalid_credentials", _a.Call("login", args: new { username = "user" + i, password = "x" }).Code);
        // blocked now, even for the correct credentials
        Assert.Equal("too_many_attempts", _a.Call("login", args: new { username = "admin", password = ApiEnv.Pw }).Code);
        Assert.Equal("too_many_attempts", _a.Call("recovery.reset", args: new { recoveryKey = _a.LastRecoveryKey, username = "admin", newPassword = "Recovered-Pass-77!" }).Code);

        _a.E.Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.True(_a.Call("login", args: new { username = "admin", password = ApiEnv.Pw }).Ok);
    }

    [Fact]
    public void Integrity_monitor_alerts_on_tampering_surfaces_it_and_needs_admin_acknowledgement()
    {
        var admin = _a.AdminToken();
        _a.Integrity.Check();
        Assert.False(_a.Call("status.public").Data!.Value.GetProperty("integrityAlert").GetBoolean());

        // attacker alters the newest day file after the service rolled to a new day (so it is closed)
        _a.Log.Append("device.connected", new { serial = "A" });
        _a.E.Clock.Advance(TimeSpan.FromDays(1));
        _a.Log.Append("device.connected", new { serial = "B" });
        var yesterday = Path.Combine(_a.E.Dir, "logs", DeviceLog.FileName(DateOnly.FromDateTime(_a.E.Clock.UtcNow.AddDays(-1))));
        File.Delete(yesterday);
        admin = _a.Login("admin"); // a day passed: the old session timed out

        _a.Integrity.Check();
        Assert.True(_a.Call("status.public").Data!.Value.GetProperty("integrityAlert").GetBoolean());
        Assert.True(_a.Call("status", admin).Data!.Value.GetProperty("integrityAlert").GetBoolean());
        Assert.Contains("devicelog", _a.Call("integrity.get", admin).Data!.Value.GetProperty("details").GetString());
        Assert.Contains(_a.Log.Query(null, null, 50), r => r.EventType == "integrity.failed");

        var op = _a.OperatorToken(admin);
        Assert.Equal("unauthorized", _a.Call("integrity.acknowledge", op).Code);
        Assert.True(_a.Call("integrity.acknowledge", admin).Ok);
        Assert.False(_a.Call("status.public").Data!.Value.GetProperty("integrityAlert").GetBoolean());

        // same unchanged damage does not re-alert, new damage would
        _a.Integrity.Check();
        Assert.False(_a.Integrity.IsAlerting);
    }

    [Fact]
    public void Unclean_shutdown_is_recorded_at_the_next_start()
    {
        StartupChecks.RecordStart(_a.Log);            // first ever start: nothing to report
        Assert.DoesNotContain(_a.Log.Query(null, null, 20), r => r.EventType == "service.unclean_shutdown");

        _a.Log.Heartbeat();                           // ...then the process dies without "service.stop"
        StartupChecks.RecordStart(_a.Log);
        Assert.Contains(_a.Log.Query(null, null, 20), r => r.EventType == "service.unclean_shutdown");

        _a.Log.Append("service.stop");                // clean stop: no report
        StartupChecks.RecordStart(_a.Log);
        Assert.Equal(1, _a.Log.Query(null, null, 50).Count(r => r.EventType == "service.unclean_shutdown"));
    }

    [Fact]
    public void Audit_mirroring_survives_a_failing_device_log()
    {
        var admin = _a.AdminToken();
        _a.Log.Dispose(); // simulate the log file becoming unusable
        var r = _a.Call("unblock", admin, _a.Pwd);
        Assert.True(r.Ok, r.Error);           // the action still completes and is in the audit table
        Assert.Contains(_a.E.Audit.Query(10), x => x.Action == "usb.unblock");
    }

    [Fact]
    public void Service_sddl_gives_admins_read_only_and_system_full_control()
    {
        var sddl = ServiceSecurity.RestrictedSddl;
        Assert.Contains("(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)", sddl);
        // the relaxed descriptor used during maintenance lets Administrators stop and delete
        var relaxedAdmins = ServiceSecurity.RelaxedSddl.Split('(').First(x => x.EndsWith(";;;BA)"));
        Assert.Contains("WP", relaxedAdmins);
        Assert.Contains("SD", relaxedAdmins);
        var admins = sddl.Split('(').First(x => x.EndsWith(";;;BA)"));
        Assert.DoesNotContain("WP", admins);   // no stop
        Assert.DoesNotContain("SD", admins);   // no delete
        Assert.DoesNotContain("DC", admins);   // no config change
        Assert.DoesNotContain("WD", admins);   // no DACL change
    }
}

public class PipeTimeoutTests
{
    [Fact]
    public async Task Silent_clients_are_dropped_and_do_not_block_others()
    {
        using var a = new ApiEnv();
        using var cts = new CancellationTokenSource();
        var name = "samp-timeout-" + Guid.NewGuid().ToString("N");
        var server = new PipeServer(name, a.Api, PipeAccessMode.AuthenticatedUsers, TimeSpan.FromMilliseconds(300)).RunAsync(cts.Token);

        await using var idle = new System.IO.Pipes.NamedPipeClientStream(".", name, System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.Asynchronous);
        await idle.ConnectAsync(5000);
        await Task.Delay(800); // never sends anything

        using var reader = new StreamReader(idle);
        var eof = await Task.WhenAny(reader.ReadLineAsync(), Task.Delay(3000));
        Assert.True(eof.IsCompleted);                       // server closed the idle connection
        Assert.True((await new PipeClient(name).SendAsync("setup.status")).Ok);

        cts.Cancel();
        try { await server.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception e) when (e is TimeoutException or AggregateException or OperationCanceledException) { }
    }
}

public class UninstallGuardTests : IDisposable
{
    private readonly ApiEnv _a = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly string _name = "samp-guard-" + Guid.NewGuid().ToString("N");
    private readonly Task _server;

    public UninstallGuardTests()
    {
        _server = new PipeServer(_name, _a.Api, PipeAccessMode.AuthenticatedUsers).RunAsync(_cts.Token);
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _server.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _a.Dispose();
    }

    private Task<(int Code, string Message)> Verify(string? pw, Func<bool>? start = null, int retries = 0) =>
        SAMP.UninstallGuard.GuardRunner.VerifyAsync(pw, new PipeClient(_name, TimeSpan.FromSeconds(2)), start, retries, TimeSpan.FromMilliseconds(10));

    [Fact]
    public void Password_file_is_read_as_utf8_trimmed_and_then_destroyed()
    {
        var f = Path.Combine(_a.E.Dir, "pw.txt");
        File.WriteAllText(f, "Pässwörd-42!\r\n");
        Assert.Equal("Pässwörd-42!", SAMP.UninstallGuard.GuardRunner.ReadAndDestroyPasswordFile(f));
        Assert.False(File.Exists(f));
        Assert.Null(SAMP.UninstallGuard.GuardRunner.ReadAndDestroyPasswordFile(f));   // missing
        File.WriteAllText(f, "\r\n");
        Assert.Null(SAMP.UninstallGuard.GuardRunner.ReadAndDestroyPasswordFile(f));   // empty
        Assert.False(File.Exists(f));
    }

    [Fact]
    public async Task A_correct_password_opens_the_maintenance_window_through_the_guard()
    {
        _a.Setup();
        Assert.Equal(0, (await Verify(ApiEnv.UninstallPw)).Code);
        Assert.True(_a.Window.IsOpen);
        Assert.False((await Verify("wrong")).Code == 0);
    }

    [Fact]
    public async Task Correct_password_lets_the_uninstall_continue()
    {
        _a.Setup();
        Assert.Equal(0, (await Verify(ApiEnv.UninstallPw)).Code);
    }

    [Fact]
    public async Task Wrong_or_missing_password_aborts_with_a_message()
    {
        _a.Setup();
        var wrong = await Verify("nope");
        Assert.Equal(1, wrong.Code);
        Assert.Contains("incorrect", wrong.Message);
        Assert.Equal(1, (await Verify(null)).Code);
        Assert.Equal(1, (await Verify("")).Code);
    }

    [Fact]
    public async Task Three_wrong_attempts_lock_even_the_correct_password_for_the_silent_uninstall_too()
    {
        _a.Setup();
        await Verify("a"); await Verify("b");
        Assert.Equal(2, (await Verify("c")).Code);
        Assert.Equal(2, (await Verify(ApiEnv.UninstallPw)).Code);
    }

    [Fact]
    public async Task Uninstall_is_allowed_when_setup_never_completed()
    {
        Assert.Equal(0, (await Verify("anything")).Code);
    }

    [Fact]
    public async Task Unreachable_service_fails_closed_and_the_guard_tries_to_start_it_once()
    {
        var starts = 0;
        var r = await SAMP.UninstallGuard.GuardRunner.VerifyAsync(ApiEnv.UninstallPw,
            new PipeClient("samp-nobody-home", TimeSpan.FromMilliseconds(200)), () => { starts++; return true; }, retries: 2, TimeSpan.FromMilliseconds(10));
        Assert.Equal(3, r.Code);
        Assert.Equal(1, starts);
        Assert.Contains("not running", r.Message);
    }
}


public class MaintenanceTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    [Fact]
    public void Correct_password_opens_the_window_wrong_or_locked_does_not()
    {
        _a.Setup();
        var wrong = _a.Call("maintenance.begin", args: new { password = "nope" });
        Assert.Equal("Wrong", wrong.Data!.Value.GetProperty("status").GetString());
        Assert.False(_a.Window.IsOpen);
        Assert.Empty(_a.RestrictionCalls);

        var ok = _a.Call("maintenance.begin", args: new { password = ApiEnv.UninstallPw });
        Assert.Equal("Ok", ok.Data!.Value.GetProperty("status").GetString());
        Assert.True(_a.Window.IsOpen);
        Assert.Equal([false], _a.RestrictionCalls);   // restriction lifted
        Assert.Contains(_a.E.Audit.Query(10), x => x.Action == "maintenance.begin");
    }

    [Fact]
    public void Lockout_applies_to_maintenance_attempts_too()
    {
        _a.Setup();
        for (var i = 0; i < 3; i++) _a.Call("maintenance.begin", args: new { password = "bad" });
        var r = _a.Call("maintenance.begin", args: new { password = ApiEnv.UninstallPw });
        Assert.Equal("Locked", r.Data!.Value.GetProperty("status").GetString());
        Assert.False(_a.Window.IsOpen);
    }

    [Fact]
    public void Window_closes_itself_and_restores_the_restriction()
    {
        _a.Setup();
        _a.Call("maintenance.begin", args: new { password = ApiEnv.UninstallPw });
        _a.E.Clock.Advance(TimeSpan.FromMinutes(14));
        _a.Window.Tick();
        Assert.True(_a.Window.IsOpen);

        _a.E.Clock.Advance(TimeSpan.FromMinutes(2));
        _a.Window.Tick();
        Assert.False(_a.Window.IsOpen);
        Assert.Equal([false, true], _a.RestrictionCalls);
        _a.Window.Tick();                              // idempotent
        Assert.Equal(2, _a.RestrictionCalls.Count);
    }

    [Fact]
    public void Before_setup_the_window_may_open_because_nothing_is_protected_yet()
    {
        var r = _a.Call("maintenance.begin", args: new { password = "anything" });
        Assert.Equal("NotSet", r.Data!.Value.GetProperty("status").GetString());
        Assert.True(_a.Window.IsOpen);
    }
}


public class InternetApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private static readonly string[] AdminOnly =
        ["internet.settings", "internet.setEnabled", "internet.setDuration", "internet.setMax", "internet.setNetworks"];

    [Fact]
    public void Status_needs_a_session_but_any_role_may_read_it()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);
        Assert.Equal("unauthorized", _a.Call("internet.status").Code);

        foreach (var token in new[] { admin, op })
        {
            var r = _a.Call("internet.status", token);
            Assert.True(r.Ok, r.Error);
            Assert.False(r.Data!.Value.GetProperty("enabled").GetBoolean());   // off until an Admin turns it on
        }
    }

    [Fact]
    public void Everything_that_changes_the_internet_is_refused_for_non_admins_and_anonymous_callers()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);
        foreach (var cmd in AdminOnly)
        {
            Assert.Equal("unauthorized", _a.Call(cmd).Code);
            var r = _a.Call(cmd, op, new { enabled = true, minutes = 30, networks = "10.0.0.0/8" });
            Assert.False(r.Ok, cmd);
            Assert.Equal("unauthorized", r.Code);   // the service reports every "not allowed" this way
        }
        Assert.False(_a.NetBlocker.Blocked);   // nothing was applied
    }

    [Fact]
    public void An_admin_can_turn_it_on_unblock_for_a_while_and_block_again()
    {
        var admin = _a.AdminToken();
        Assert.True(_a.Call("internet.setEnabled", admin, new { enabled = true }).Ok);
        Assert.True(_a.NetBlocker.Blocked);
        Assert.True(_a.Call("internet.status", admin).Data!.Value.GetProperty("isBlocked").GetBoolean());

        var un = _a.Call("internet.unblock", admin, new { minutes = 30, password = ApiEnv.Pw });
        Assert.True(un.Ok, un.Error);
        Assert.False(_a.NetBlocker.Blocked);
        var st = _a.Call("internet.status", admin).Data!.Value;
        Assert.False(st.GetProperty("isBlocked").GetBoolean());
        Assert.InRange(st.GetProperty("remainingSeconds").GetDouble(), 1790, 1800);

        Assert.True(_a.Call("internet.block", admin).Ok);
        Assert.True(_a.NetBlocker.Blocked);
    }

    [Fact]
    public void Unblocking_is_refused_while_the_feature_is_off()
    {
        var admin = _a.AdminToken();
        var r = _a.Call("internet.unblock", admin, new { minutes = 30, password = ApiEnv.Pw });
        Assert.False(r.Ok);
        Assert.Contains("switched off", r.Error);
    }

    [Fact]
    public void Allowed_networks_are_validated_and_reported_back()
    {
        var admin = _a.AdminToken();
        _a.Call("internet.setEnabled", admin, new { enabled = true });

        var bad = _a.Call("internet.setNetworks", admin, new { networks = "10.0.0.0/8\nnope" });
        Assert.False(bad.Ok);
        Assert.Contains("nope", bad.Error);

        Assert.True(_a.Call("internet.setNetworks", admin, new { networks = "10.0.0.0/8\n172.31.18.136\n203.0.113.0/24" }).Ok);
        var s = _a.Call("internet.settings", admin).Data!.Value;
        Assert.True(s.GetProperty("enabled").GetBoolean());
        Assert.Equal(["10.0.0.0/8", "172.31.18.136", "203.0.113.0/24"], s.GetProperty("allowedNetworks").GetString()!.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("127.0.0.0/8", s.GetProperty("builtInNetworks").GetString());
        Assert.DoesNotContain("203.0.113.9", _a.NetBlocker.Addresses);   // sanity: the rule holds ranges, never single allowed hosts
    }
}

public class ItUnlockCodeApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private (string admin, string op) Tokens()
    {
        var admin = _a.AdminToken();
        return (admin, _a.OperatorToken(admin));
    }

    /// <summary>An Admin sets the shared key up the way the Policy page does: password plus the code the app shows.</summary>
    private void SetUp(string admin)
    {
        var r = _a.Call("totp.provision", admin, new { password = ApiEnv.Pw, secret = _a.SecretText, periodSeconds = 300, code = _a.CodeNow() });
        Assert.True(r.Ok, r.Error);
        _a.E.Clock.Advance(TimeSpan.FromMinutes(5));   // the confirmation code is spent; the next ones are fresh
    }

    private bool UsbBlocked => _a.Blocker.Blocked;

    [Fact]
    public void Before_the_code_is_set_up_an_operator_unblocks_usb_with_the_password_alone()
    {
        var (_, op) = Tokens();
        Assert.False(_a.Call("totp.status", op).Data!.Value.GetProperty("requiredForYou").GetBoolean());

        Assert.Equal("password_required", _a.Call("unblock", op).Code);
        var wrong = _a.Call("unblock", op, new { password = "nope" });
        Assert.Equal("invalid_credentials", wrong.Code);
        Assert.True(UsbBlocked);

        Assert.True(_a.Call("unblock", op, _a.Pwd).Ok);
        Assert.False(UsbBlocked);
    }

    [Fact]
    public void Admins_need_only_their_password_even_when_the_code_is_set_up()
    {
        var (admin, _) = Tokens();
        SetUp(admin);
        Assert.Equal("password_required", _a.Call("unblock", admin).Code);          // the password is checked by the service now
        Assert.Equal("invalid_credentials", _a.Call("unblock", admin, new { password = "x" }).Code);
        Assert.True(UsbBlocked);
        Assert.True(_a.Call("unblock", admin, _a.Pwd).Ok);                          // no code asked for
        Assert.False(UsbBlocked);
        Assert.False(_a.Call("totp.status", admin).Data!.Value.GetProperty("requiredForYou").GetBoolean());
    }

    [Fact]
    public void Once_set_up_an_operator_needs_the_password_and_a_valid_code_and_each_code_works_once()
    {
        var (admin, op) = Tokens();
        SetUp(admin);
        var status = _a.Call("totp.status", op).Data!.Value;
        Assert.True(status.GetProperty("provisioned").GetBoolean());
        Assert.True(status.GetProperty("requiredForYou").GetBoolean());
        Assert.Equal(300, status.GetProperty("periodSeconds").GetInt32());

        Assert.Equal("totp_required", _a.Call("unblock", op, _a.Pwd).Code);
        var bad = _a.CodeNow() == "000000" ? "000001" : "000000";
        Assert.Equal("totp_invalid", _a.Call("unblock", op, new { password = ApiEnv.Pw, totp = bad }).Code);
        Assert.True(UsbBlocked);                                                    // nothing was unblocked by a wrong or missing code

        var code = _a.CodeNow();
        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = code }).Ok);
        Assert.False(UsbBlocked);
        Assert.True(_a.Call("block", op).Ok);                                       // blocking again never needs a code
        Assert.True(UsbBlocked);

        Assert.Equal("totp_used", _a.Call("unblock", op, new { password = ApiEnv.Pw, totp = code }).Code);   // the same code again
        Assert.True(UsbBlocked);
        _a.E.Clock.Advance(TimeSpan.FromMinutes(5));                                 // the code rotates
        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = _a.CodeNow() }).Ok);
    }

    [Fact]
    public void A_wrong_password_never_uses_up_a_code()
    {
        var (admin, op) = Tokens();
        SetUp(admin);
        var code = _a.CodeNow();
        Assert.Equal("invalid_credentials", _a.Call("unblock", op, new { password = "nope", totp = code }).Code);
        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = code }).Ok);   // same code, still good
    }

    [Fact]
    public void One_code_can_open_usb_and_the_internet_but_neither_twice()
    {
        var (admin, op) = Tokens();
        SetUp(admin);
        _a.Call("internet.setEnabled", admin, new { enabled = true });
        var code = _a.CodeNow();

        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = code }).Ok);
        Assert.True(_a.Call("internet.unblock", op, new { password = ApiEnv.Pw, totp = code, minutes = 30 }).Ok);
        Assert.False(_a.NetBlocker.Blocked);
        _a.Call("block", op); _a.Call("internet.block", op);
        Assert.Equal("totp_used", _a.Call("internet.unblock", op, new { password = ApiEnv.Pw, totp = code }).Code);
        Assert.True(_a.NetBlocker.Blocked);
    }

    [Fact]
    public void An_operator_can_unblock_and_block_the_internet_with_just_a_password_until_the_code_is_set_up()
    {
        var (admin, op) = Tokens();
        _a.Call("internet.setEnabled", admin, new { enabled = true });
        Assert.True(_a.Call("internet.unblock", op, _a.Pwd).Ok);
        Assert.False(_a.NetBlocker.Blocked);
        Assert.True(_a.Call("internet.block", op).Ok);
        Assert.True(_a.NetBlocker.Blocked);
    }

    [Fact]
    public void Operator_internet_unblocks_are_limited_to_the_configured_duration_and_never_until_reboot()
    {
        var (admin, op) = Tokens();
        SetUp(admin);
        _a.Call("internet.setEnabled", admin, new { enabled = true });

        var code = _a.CodeNow();
        var reboot = _a.Call("internet.unblock", op, new { password = ApiEnv.Pw, totp = code, untilReboot = true });
        Assert.Equal("unauthorized", reboot.Code);
        Assert.True(_a.NetBlocker.Blocked);
        var usbReboot = _a.Call("unblock", op, new { password = ApiEnv.Pw, totp = code, untilReboot = true });
        Assert.Equal("unauthorized", usbReboot.Code);

        // those refusals came before the code was checked, so it is still usable
        Assert.True(_a.Call("internet.unblock", op, new { password = ApiEnv.Pw, totp = code, minutes = 30 }).Ok);
        Assert.False(_a.NetBlocker.Blocked);
    }

    [Fact]
    public void Operators_can_block_the_internet_again_without_a_code_but_viewers_cannot_do_anything()
    {
        var (admin, op) = Tokens();
        _a.Call("internet.setEnabled", admin, new { enabled = true });
        SetUp(admin);
        Assert.True(_a.Call("internet.unblock", admin, new { password = ApiEnv.Pw, minutes = 30 }).Ok);
        Assert.False(_a.NetBlocker.Blocked);
        Assert.True(_a.Call("internet.block", op).Ok);
        Assert.True(_a.NetBlocker.Blocked);

        _a.Call("users.create", admin, new { username = "view", password = ApiEnv.Pw, role = "Viewer", mustChangePassword = false });
        var v = _a.Login("view");
        Assert.Equal("unauthorized", _a.Call("internet.unblock", v, _a.Pwd).Code);
        Assert.Equal("unauthorized", _a.Call("internet.block", v).Code);
        Assert.Equal("unauthorized", _a.Call("internet.unblock").Code);
    }

    [Fact]
    public void Five_wrong_codes_lock_the_code_out_for_everyone_until_it_ends()
    {
        var (admin, op) = Tokens();
        SetUp(admin);
        var bad = _a.CodeNow() == "000000" ? "000001" : "000000";
        for (var i = 0; i < 5; i++) Assert.Equal("totp_invalid", _a.Call("unblock", op, new { password = ApiEnv.Pw, totp = bad }).Code);

        var locked = _a.Call("unblock", op, new { password = ApiEnv.Pw, totp = _a.CodeNow() });
        Assert.Equal("totp_locked", locked.Code);                                    // even the right code is refused now
        Assert.True(UsbBlocked);
        Assert.True(_a.Call("unblock", admin, _a.Pwd).Ok);                           // Admins are unaffected: no code involved

        _a.E.Clock.Advance(TotpService.LockoutDuration + TimeSpan.FromMinutes(5));   // long enough for the idle sign-out too
        var admin2 = _a.Login("admin");
        var op2 = _a.Login("oper");
        Assert.True(_a.Call("block", admin2).Ok);
        Assert.True(_a.Call("unblock", op2, new { password = ApiEnv.Pw, totp = _a.CodeNow() }).Ok);
    }

    [Fact]
    public void Only_an_admin_can_set_the_code_up_or_remove_it_and_only_with_their_password_and_a_matching_code()
    {
        var (admin, op) = Tokens();
        var args = new { password = ApiEnv.Pw, secret = _a.SecretText, periodSeconds = 300, code = _a.CodeNow() };

        Assert.Equal("unauthorized", _a.Call("totp.provision", op, args).Code);
        Assert.Equal("unauthorized", _a.Call("totp.clear", op, _a.Pwd).Code);
        Assert.Equal("password_required", _a.Call("totp.provision", admin, new { secret = _a.SecretText, periodSeconds = 300, code = _a.CodeNow() }).Code);
        Assert.Equal("invalid_credentials", _a.Call("totp.provision", admin, new { password = "x", secret = _a.SecretText, periodSeconds = 300, code = _a.CodeNow() }).Code);

        var wrongCode = _a.CodeNow() == "000000" ? "000001" : "000000";
        var rejected = _a.Call("totp.provision", admin, new { password = ApiEnv.Pw, secret = _a.SecretText, periodSeconds = 300, code = wrongCode });
        Assert.False(rejected.Ok);
        Assert.Contains("does not match", rejected.Error);
        Assert.False(_a.Totp.IsProvisioned);

        Assert.True(_a.Call("totp.provision", admin, args).Ok);
        Assert.True(_a.Totp.IsProvisioned);
        Assert.DoesNotContain(_a.SecretText, string.Join("|", _a.E.Audit.Query(50).Select(a => a.Details)));   // the secret never reaches the audit log

        Assert.Equal("invalid_credentials", _a.Call("totp.clear", admin, new { password = "x" }).Code);
        Assert.True(_a.Call("totp.clear", admin, _a.Pwd).Ok);
        Assert.False(_a.Totp.IsProvisioned);
        Assert.True(_a.Call("unblock", op, _a.Pwd).Ok);                              // back to password-only
    }
}

public class TotpInstallImportTests : IDisposable
{
    private readonly ApiEnv _a = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "samp-prov-" + Guid.NewGuid().ToString("N"));
    public void Dispose() { _a.Dispose(); try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private void Drop(string text) { Directory.CreateDirectory(_dir); File.WriteAllText(Path.Combine(_dir, TotpProvisioning.FileName), text); }

    [Fact]
    public void Nothing_happens_when_the_installer_left_no_file()
    {
        Assert.False(TotpProvisioning.ImportPending(_a.Totp, _a.E.Audit, _dir));
        Assert.False(_a.Totp.IsProvisioned);
    }

    [Fact]
    public void The_installers_secret_is_imported_with_its_period_and_the_file_is_destroyed()
    {
        Drop($"# comment\r\n{_a.SecretText}\r\n60\r\n");
        Assert.True(TotpProvisioning.ImportPending(_a.Totp, _a.E.Audit, _dir));
        Assert.True(_a.Totp.IsProvisioned);
        Assert.Equal(60, _a.Totp.PeriodSeconds);
        Assert.False(File.Exists(Path.Combine(_dir, TotpProvisioning.FileName)));
        Assert.False(Directory.Exists(_dir));                                        // the empty folder goes too
        Assert.Contains(_a.E.Audit.Query(10), x => x.Action == "totp.provisioned" && x.Details!.Contains("installer"));
    }

    [Fact]
    public void The_default_period_is_five_minutes_when_the_file_has_only_the_key()
    {
        Drop(_a.SecretText);
        TotpProvisioning.ImportPending(_a.Totp, _a.E.Audit, _dir);
        Assert.Equal(300, _a.Totp.PeriodSeconds);
        var op = _a.OperatorToken(_a.AdminToken());
        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = _a.CodeNow() }).Ok);   // a code from the matching app unlocks
    }

    [Fact]
    public void A_damaged_file_is_logged_and_removed_without_leaving_half_a_secret_behind()
    {
        Drop("this is not base32 !!!");
        Assert.True(TotpProvisioning.ImportPending(_a.Totp, _a.E.Audit, _dir));
        Assert.False(_a.Totp.IsProvisioned);
        Assert.False(File.Exists(Path.Combine(_dir, TotpProvisioning.FileName)));
        Assert.Contains(_a.E.Audit.Query(10), x => x.Action == "totp.import_failed");
    }
}

public class DeviceBlockedAlertTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private static object Stick(bool enabled = true, string name = "SanDisk Cruzer Blade") =>
        new { instanceId = @"USB\VID_0781&PID_5567\4C53", vendorId = "0781", productId = "5567", serial = "4C53", classCode = "08", name, massStorage = true, enabled };

    private static object Keyboard() =>
        new { instanceId = @"USB\VID_046D&PID_C31C\KB1", vendorId = "046D", productId = "C31C", serial = "KB1", classCode = "03", name = "USB Keyboard", massStorage = false, enabled = true };

    /// <summary>What the app does: ask without signing in, no token.</summary>
    private System.Text.Json.JsonElement Poll(long afterId)
    {
        var r = _a.Call("alerts.poll", args: new { afterId });
        Assert.True(r.Ok, r.Error);
        return r.Data!.Value;
    }

    [Fact]
    public void A_stick_plugged_in_while_usb_is_blocked_raises_an_alert_with_its_name_and_class()
    {
        _a.Setup();
        Assert.True(_a.CallMonitor("device.arrived", new { device = Stick(), windowsUser = "ACME\\ann" }).Ok);

        var p = Poll(0);
        var alert = Assert.Single(p.GetProperty("alerts").EnumerateArray().ToList());
        Assert.Equal("SanDisk Cruzer Blade", alert.GetProperty("name").GetString());
        Assert.Equal("Mass Storage", alert.GetProperty("className").GetString());
        Assert.Equal("0781", alert.GetProperty("vendorId").GetString());
        Assert.Contains("blocked globally", alert.GetProperty("reason").GetString());
        Assert.Equal(1, alert.GetProperty("id").GetInt64());
        Assert.Equal(1, p.GetProperty("latestId").GetInt64());
    }

    [Fact]
    public void Asking_needs_no_sign_in_and_a_first_ask_only_learns_where_things_are()
    {
        _a.Setup();
        _a.CallMonitor("device.arrived", new { device = Stick() });

        var first = Poll(-1);                                       // a freshly started app: do not replay yesterday's alerts
        Assert.Equal(1, first.GetProperty("latestId").GetInt64());
        Assert.Empty(first.GetProperty("alerts").EnumerateArray());

        Assert.Empty(Poll(1).GetProperty("alerts").EnumerateArray());   // nothing new since id 1

        _a.CallMonitor("device.arrived", new { device = Stick(name: "Kingston DataTraveler") });
        var next = Poll(1);
        var alert = Assert.Single(next.GetProperty("alerts").EnumerateArray().ToList());
        Assert.Equal("Kingston DataTraveler", alert.GetProperty("name").GetString());
        Assert.Equal(2, next.GetProperty("latestId").GetInt64());
    }

    [Fact]
    public void Devices_that_are_allowed_raise_nothing()
    {
        _a.Setup();
        _a.CallMonitor("device.arrived", new { device = Keyboard() });          // not mass storage: untouched
        Assert.Equal(0, Poll(-1).GetProperty("latestId").GetInt64());

        var admin = _a.Login("admin");
        _a.Call("unblock", admin, _a.Pwd);                                     // USB is open for a while
        _a.CallMonitor("device.arrived", new { device = Stick() });
        Assert.Equal(0, Poll(-1).GetProperty("latestId").GetInt64());
    }

    [Fact]
    public void A_device_that_was_already_attached_when_the_monitor_started_is_not_news()
    {
        _a.Setup();
        _a.CallMonitor("device.present", new { device = Stick() });
        Assert.Equal(0, Poll(-1).GetProperty("latestId").GetInt64());
    }

    [Fact]
    public void A_stick_left_plugged_in_is_reported_when_the_unblock_window_ends_and_the_block_returns()
    {
        _a.Setup();
        var admin = _a.Login("admin");
        _a.Devices.Devices.Add(new SAMP.Core.DeviceInfo(@"USB\VID_0781&PID_5567\4C53", "0781", "5567", "4C53", "08", null, "SanDisk Cruzer Blade", true, true));
        Assert.True(_a.Call("unblock", admin, _a.Pwd).Ok);
        Assert.Equal(0, Poll(-1).GetProperty("latestId").GetInt64());          // opening the window blocks nothing

        _a.E.Clock.Advance(TimeSpan.FromMinutes(121));
        _a.Manager.Tick();                                                      // the auto-block timer runs out

        var alert = Assert.Single(Poll(0).GetProperty("alerts").EnumerateArray().ToList());
        Assert.Equal("SanDisk Cruzer Blade", alert.GetProperty("name").GetString());

        _a.Manager.Tick();                                                      // and a later tick does not announce it again
        Assert.Equal(1, Poll(-1).GetProperty("latestId").GetInt64());
    }

    [Fact]
    public void A_rule_that_blocks_a_device_says_which_rule()
    {
        _a.Setup();
        var admin = _a.Login("admin");
        var rule = _a.Call("rules.add", admin, new { name = "No keyboards", enabled = true, action = "Block", matchType = "VendorProduct", value = "046D:C31C", scope = "Always" });
        Assert.True(rule.Ok, rule.Error);
        _a.CallMonitor("device.arrived", new { device = Keyboard() });
        var alert = Assert.Single(Poll(0).GetProperty("alerts").EnumerateArray().ToList());
        Assert.Equal("USB Keyboard", alert.GetProperty("name").GetString());
        Assert.Equal("Human Interface (keyboard/mouse)", alert.GetProperty("className").GetString());
        Assert.Contains("No keyboards", alert.GetProperty("reason").GetString());
    }

    [Fact]
    public void Blocking_or_unblocking_the_internet_raises_no_alert()
    {
        var admin = _a.AdminToken();
        _a.Call("internet.setEnabled", admin, new { enabled = true });              // turning it on blocks the internet at once
        _a.Call("internet.unblock", admin, new { password = ApiEnv.Pw, minutes = 30 });
        _a.Call("internet.block", admin);
        Assert.True(_a.NetBlocker.Blocked);
        Assert.Equal(0, Poll(-1).GetProperty("latestId").GetInt64());               // the popup is for USB devices only
    }

    [Fact]
    public void An_unnamed_device_still_gets_a_readable_alert()
    {
        _a.Setup();
        _a.CallMonitor("device.arrived", new { device = Stick(name: "  ") });
        Assert.Equal("USB device", Assert.Single(Poll(0).GetProperty("alerts").EnumerateArray().ToList()).GetProperty("name").GetString());
    }
}

public class StuckDeviceApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private const string Id = @"USB\VID_0781&PID_5581\0401B466";

    // The real device from the field, as the monitor reports it: plugged in while blocked, left with no driver (code 28).
    private static object Stuck() =>
        new { instanceId = Id, vendorId = "0781", productId = "5581", serial = "0401B466", classCode = "08", name = " SanDisk 3.2Gen1", massStorage = true, enabled = true, problemCode = 28 };

    private System.Text.Json.JsonElement Poll(long afterId) => _a.Call("alerts.poll", args: new { afterId }).Data!.Value;

    [Fact]
    public void A_stick_that_windows_already_refused_is_still_announced_and_logged_as_blocked()
    {
        _a.Setup();
        var r = _a.CallMonitor("device.arrived", new { device = Stuck() });
        Assert.True(r.Ok, r.Error);
        Assert.Equal("Block", r.Data!.Value.GetProperty("decision").GetString());
        Assert.Empty(_a.Devices.Calls);                                          // nothing to switch off: it already has no driver
        var alert = Assert.Single(Poll(0).GetProperty("alerts").EnumerateArray().ToList());
        Assert.Equal("SanDisk 3.2Gen1", alert.GetProperty("name").GetString());
    }

    [Fact]
    public void Unblocking_through_the_api_brings_the_stuck_stick_back()
    {
        _a.Setup();
        var admin = _a.Login("admin");
        _a.Devices.Devices.Add(new SAMP.Core.DeviceInfo(Id, "0781", "5581", "0401B466", "08", null, "SanDisk 3.2Gen1", true, true, 28));
        Assert.True(_a.Call("unblock", admin, _a.Pwd).Ok);
        Assert.Equal([Id], _a.Devices.Revived);
        Assert.Equal(0, _a.Devices.Devices[0].ProblemCode);
    }

    [Fact]
    public void The_alert_reaches_the_user_even_when_the_app_is_not_running()
    {
        _a.Setup();
        var started = new List<string>();
        using var relay = new AlertRelay(() => false, p => { started.Add(p); return true; }, Timeout.InfiniteTimeSpan);
        _a.Alerts.AlertAdded += relay.OnAlert;

        _a.CallMonitor("device.arrived", new { device = Stuck() });
        Assert.True(relay.Flush());

        Assert.True(BlockAlertPayload.TryDecode(Assert.Single(started), out var sent));
        Assert.Equal("SanDisk 3.2Gen1", Assert.Single(sent).Name);
        Assert.Equal("Mass Storage", sent[0].ClassName);
    }
}

public class AuditShowsWhoApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private static System.Text.Json.JsonElement RowFor(System.Text.Json.JsonElement rows, string action) =>
        rows.EnumerateArray().First(r => r.GetProperty("action").GetString() == action);

    private System.Text.Json.JsonElement Audit(string adminToken) => _a.Call("audit.query", adminToken, new { limit = 100 }).Data!.Value;

    [Fact]
    public void The_audit_log_shows_the_name_of_the_user_who_unblocked_and_blocked_usb()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);
        Assert.True(_a.Call("unblock", op, _a.Pwd).Ok);
        Assert.True(_a.Call("block", admin).Ok);

        var rows = Audit(admin);
        var un = RowFor(rows, "usb.unblock");
        Assert.Equal("oper", un.GetProperty("userName").GetString());
        Assert.Contains("by oper (Operator)", un.GetProperty("details").GetString());
        var bl = RowFor(rows, "usb.block");
        Assert.Equal("admin", bl.GetProperty("userName").GetString());
        Assert.Contains("ended the unblock opened by oper (Operator)", bl.GetProperty("details").GetString());
    }

    [Fact]
    public void The_internet_is_attributed_too_and_automatic_actions_show_as_the_system()
    {
        var admin = _a.AdminToken();
        _a.Call("internet.setEnabled", admin, new { enabled = true });
        Assert.True(_a.Call("internet.unblock", admin, new { password = ApiEnv.Pw, minutes = 5 }).Ok);
        _a.E.Clock.Advance(TimeSpan.FromMinutes(6));
        _a.Internet.Tick();

        var rows = Audit(_a.Login("admin"));
        Assert.Equal("admin", RowFor(rows, "net.enabled").GetProperty("userName").GetString());
        Assert.Equal("admin", RowFor(rows, "net.unblock").GetProperty("userName").GetString());
        var auto = RowFor(rows, "net.autoblock");
        Assert.Equal("System", auto.GetProperty("userName").GetString());
        Assert.Contains("the unblock was by admin (Admin)", auto.GetProperty("details").GetString());
    }

    [Fact]
    public void An_unblock_approved_with_the_it_code_says_so_in_the_log()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);
        _a.Call("totp.provision", admin, new { password = ApiEnv.Pw, secret = _a.SecretText, periodSeconds = 300, code = _a.CodeNow() });
        _a.E.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(_a.Call("unblock", op, new { password = ApiEnv.Pw, totp = _a.CodeNow() }).Ok);

        var rows = Audit(admin);
        var accepted = RowFor(rows, "totp.accepted");
        Assert.Equal("oper", accepted.GetProperty("userName").GetString());
        Assert.Equal("oper", RowFor(rows, "usb.unblock").GetProperty("userName").GetString());
    }

}


public class DontLogApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    private static object Keyboard(string serial = "KB1") =>
        new { instanceId = @"USB\VID_046D&PID_C31C\" + serial, vendorId = "046D", productId = "C31C", serial, classCode = "03", name = "Logitech Keyboard", massStorage = false, enabled = true };

    private static object Stick() =>
        new { instanceId = @"USB\VID_0781&PID_5581\S1", vendorId = "0781", productId = "5581", serial = "S1", classCode = "08", name = "SanDisk", massStorage = true, enabled = true };

    private string Admin() => _a.AdminToken();

    private List<string> LoggedEvents(string admin) =>
        _a.Call("devicelog.query", admin, new { limit = 500 }).Data!.Value.EnumerateArray()
          .Where(r => r.GetProperty("eventType").GetString()!.StartsWith("device."))
          .Select(r => r.GetProperty("eventType").GetString() + ":" + r.GetProperty("payload").GetString()).ToList();

    private void AddRule(string admin, string value, string matchType = "VendorId", string action = "Allow", bool dontLog = true, string scope = "Always")
    {
        var r = _a.Call("rules.add", admin, new { name = "Hidden", enabled = true, action, matchType, value, scope, dontLog });
        Assert.True(r.Ok, r.Error);
    }

    [Fact]
    public void Devices_matching_a_dont_log_rule_are_not_written_to_the_log_on_arrival_or_removal_while_others_still_are()
    {
        var admin = Admin();
        AddRule(admin, "046D");

        Assert.True(_a.CallMonitor("device.arrived", new { device = Keyboard() }).Ok);
        Assert.True(_a.CallMonitor("device.removed", new { device = Keyboard() }).Ok);
        Assert.True(_a.CallMonitor("device.present", new { device = Keyboard("KB9") }).Ok);
        Assert.Empty(LoggedEvents(admin));

        Assert.True(_a.CallMonitor("device.arrived", new { device = Stick() }).Ok);
        Assert.True(_a.CallMonitor("device.removed", new { device = Stick() }).Ok);
        var logged = LoggedEvents(admin);
        Assert.Equal(2, logged.Count);
        Assert.All(logged, l => Assert.Contains("SanDisk", l));
        Assert.DoesNotContain(logged, l => l.Contains("Logitech"));
    }

    [Fact]
    public void The_device_activity_table_on_the_dashboard_leaves_them_out_too()
    {
        var admin = Admin();
        AddRule(admin, "046D");
        _a.CallMonitor("device.arrived", new { device = Keyboard() });
        _a.CallMonitor("device.arrived", new { device = Stick() });
        var rows = _a.Call("devices.recent", admin, new { limit = 50 }).Data!.Value.EnumerateArray().ToList();
        Assert.Equal(["SanDisk"], rows.Select(r => r.GetProperty("name").GetString()));
    }

    [Fact]
    public void A_blocked_device_with_dont_log_is_still_blocked_and_still_raises_the_alert_only_the_log_entry_is_left_out()
    {
        var admin = Admin();
        AddRule(admin, "0781", action: "Block");
        var r = _a.CallMonitor("device.arrived", new { device = Stick() });
        Assert.Equal("Block", r.Data!.Value.GetProperty("decision").GetString());
        Assert.Equal(1, _a.Alerts.LatestId);                                   // the popup still appears
        Assert.Equal([(@"USB\VID_0781&PID_5581\S1", false)], _a.Devices.Calls);   // and the device is switched off
        Assert.Empty(LoggedEvents(admin));
    }

    [Fact]
    public void Changing_the_rule_back_makes_the_device_logged_again_and_the_flag_comes_back_in_the_list()
    {
        var admin = Admin();
        AddRule(admin, "046D");
        var listed = _a.Call("rules.list", admin).Data!.Value.EnumerateArray().Single();
        Assert.True(listed.GetProperty("dontLog").GetBoolean());

        var id = listed.GetProperty("id").GetInt64();
        Assert.True(_a.Call("rules.update", admin, new { id, name = "Hidden", enabled = true, action = "Allow", matchType = "VendorId", value = "046D", scope = "Always", dontLog = false }).Ok);
        Assert.False(_a.Call("rules.list", admin).Data!.Value.EnumerateArray().Single().GetProperty("dontLog").GetBoolean());

        _a.CallMonitor("device.arrived", new { device = Keyboard() });
        Assert.Single(LoggedEvents(admin));
    }

    [Fact]
    public void A_rule_that_only_applies_while_blocked_does_not_hide_devices_during_an_unblock_window()
    {
        var admin = Admin();
        AddRule(admin, "046D", scope: "OnlyWhenLocked");
        _a.CallMonitor("device.arrived", new { device = Keyboard() });
        Assert.Empty(LoggedEvents(admin));                                      // USB is blocked: the rule applies

        Assert.True(_a.Call("unblock", admin, _a.Pwd).Ok);
        _a.CallMonitor("device.arrived", new { device = Keyboard("KB2") });
        Assert.Single(LoggedEvents(admin));                                     // window open: the rule is off, the device is logged
    }

    [Fact]
    public void Setting_the_option_is_itself_recorded_in_the_audit_log_so_it_cannot_be_used_to_hide_things_quietly()
    {
        var admin = Admin();
        AddRule(admin, "046D");
        var audit = _a.Call("audit.query", admin, new { limit = 50 }).Data!.Value.EnumerateArray();
        var row = audit.First(r => r.GetProperty("action").GetString() == "rule.add");
        Assert.Contains("dontLog=true", row.GetProperty("details").GetString());
        Assert.Equal("admin", row.GetProperty("userName").GetString());
    }

    [Fact]
    public void Only_an_admin_can_create_such_a_rule()
    {
        var admin = Admin();
        var op = _a.OperatorToken(admin);
        var r = _a.Call("rules.add", op, new { name = "x", action = "Allow", matchType = "VendorId", value = "046D", dontLog = true });
        Assert.False(r.Ok);
        Assert.Equal("unauthorized", r.Code);
    }
}
