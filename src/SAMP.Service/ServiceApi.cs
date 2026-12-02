using System.Text.Json;
using SAMP.Core;
using SAMP.Ipc;
using SAMP.Logging;
using SAMP.Security;
using SAMP.Usb;

namespace SAMP.Service;

public sealed record UserDto(long Id, string Username, string DisplayName, string Role, bool IsActive, bool MustChangePassword,
    DateTime? LockedUntilUtc, DateTime? LastLoginUtc);

/// <summary>
/// The only entry point the UI/installer can reach. Authentication and role checks happen here, never in the client.
/// </summary>
public sealed class ServiceApi : IIpcHandler
{
    private readonly UserService _users;
    private readonly IUserStore _userStore;
    private readonly SessionManager _sessions;
    private readonly UnblockManager _unblock;
    private readonly BlockRuleService _rules;
    private readonly UninstallPasswordService _uninstall;
    private readonly IAuditLog _audit;
    private readonly DeviceLog _deviceLog;
    private readonly ISettingsStore _settings;
    private readonly LogMaintenance _maintenance;
    private readonly RecoveryKeyService _recovery;
    private readonly LoginThrottle _throttle;
    private readonly IntegrityMonitor _integrity;
    private readonly MaintenanceWindow _window;
    private readonly InternetAccessManager? _internet;
    private readonly TotpService? _totp;
    private readonly BlockAlertBuffer? _alerts;
    private readonly NetNoticeBuffer? _notices;
    private readonly CaptureStatus? _capture;
    private readonly LogExportService? _export;

    public ServiceApi(UserService users, IUserStore userStore, SessionManager sessions, UnblockManager unblock, BlockRuleService rules,
        UninstallPasswordService uninstall, IAuditLog audit, DeviceLog deviceLog, ISettingsStore settings, LogMaintenance maintenance,
        RecoveryKeyService recovery, LoginThrottle throttle, IntegrityMonitor integrity, MaintenanceWindow window,
        InternetAccessManager? internet = null, TotpService? totp = null, BlockAlertBuffer? alerts = null, LogExportService? export = null, NetNoticeBuffer? notices = null, CaptureStatus? capture = null)
    {
        _users = users; _userStore = userStore; _sessions = sessions; _unblock = unblock; _rules = rules;
        _uninstall = uninstall; _audit = audit; _deviceLog = deviceLog; _settings = settings; _maintenance = maintenance;
        _recovery = recovery; _throttle = throttle; _integrity = integrity; _window = window; _internet = internet; _totp = totp; _alerts = alerts; _export = export; _notices = notices; _capture = capture;
        _users.UserAccessChanged += id => _sessions.RevokeAllForUser(id);
    }

    public Task<IpcResponse> HandleAsync(IpcRequest req, CancellationToken ct)
    {
        try
        {
            return Task.FromResult(IpcResponse.Success(Dispatch(req)));
        }
        catch (LoginFailure e) { return Task.FromResult(IpcResponse.Fail(e.Code, e.Message)); }
        catch (UnauthorizedAccessException e) { return Task.FromResult(IpcResponse.Fail("unauthorized", e.Message)); }
        catch (PasswordPolicyException e) { return Task.FromResult(IpcResponse.Fail("password_policy", e.Message)); }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or KeyNotFoundException or FormatException or JsonException)
        {
            return Task.FromResult(IpcResponse.Fail("invalid", e.Message));
        }
        catch (Exception e)
        {
            try { _deviceLog.Append("service.error", new { command = req.Command, error = e.GetType().Name }); } catch { /* ignore */ }
            return Task.FromResult(IpcResponse.Fail("error", "Internal error."));
        }
    }

    private LogExportService Export() => _export ?? throw new InvalidOperationException("Log export is not available in this build.");

    private TotpService TotpSvc() => _totp ?? throw new InvalidOperationException("The IT unlock code is not available in this build.");

    /// <summary>The password is verified here, by the service, so the unblock cannot be reached by skipping the screen's prompt.</summary>
    private void RequirePassword(User me, Args a)
    {
        var password = a.OptStr("password");
        if (string.IsNullOrEmpty(password)) throw new LoginFailure("password_required", "Re-enter your password to continue.");
        if (_users.Authenticate(me.Username, password).Status != AuthStatus.Success) throw new LoginFailure("invalid_credentials", "Password is incorrect.");
    }

    /// <summary>
    /// Re-authentication for unblocking. Admins: their password. Operators: their password and the IT unlock code (once it is set up on this PC).
    /// The password is checked first, so a wrong password never uses up a code.
    /// </summary>
    private void Reauthenticate(User me, Session session, Args a, TotpPurpose purpose)
    {
        RequirePassword(me, a);
        if (session.Role != Role.Operator) return;

        if (_totp is not { IsProvisioned: true })
            return;   // USB and internet: password only until the IT code has been set up

        var code = a.OptStr("totp");
        if (string.IsNullOrWhiteSpace(code)) throw new LoginFailure("totp_required", "Enter the 6-digit code from the IT Admin.");
        var r = _totp.Verify(code.Trim(), purpose, session.UserId);
        switch (r.Status)
        {
            case TotpStatus.Ok:
                _audit.Append(session.UserId, "totp.accepted", $"{purpose}: the IT unlock code was accepted for this unblock");
                return;
            case TotpStatus.Replay: throw new LoginFailure("totp_used", "That code has already been used. Ask the IT Admin for the next code.");
            case TotpStatus.Locked: throw new LoginFailure("totp_locked", $"Too many wrong codes. Try again after {r.LockedUntilUtc:HH:mm:ss} UTC.");
            default: throw new LoginFailure("totp_invalid", "That code is wrong or has expired. Ask the IT Admin for the current code.");
        }
    }

    private InternetAccessManager Internet() =>
        _internet ?? throw new InvalidOperationException("Internet control is not available in this build.");

    private object? Dispatch(IpcRequest req)
    {
        var a = new Args(req.Args);
        switch (req.Command)
        {
            // ---- public (no session) ----------------------------------------------------------
            case "setup.status":
                return new { needsSetup = _userStore.List().Count == 0 };

            case "setup.complete":
            {
                // Admin account and the mandatory uninstall password are created together, only once.
                // Validate both secrets first so a rejected uninstall password cannot leave a half-finished setup behind.
                _uninstall.EnsureAcceptable(a.Str("uninstallPassword"));
                var admin = _users.CreateInitialAdmin(a.Str("username"), a.OptStr("displayName") ?? "", a.Str("password"));
                _uninstall.SetInitial(admin.Id, a.Str("uninstallPassword"));
                var recoveryKey = _recovery.IssueInitial(admin.Id); // shown once; only its hash is stored
                _unblock.Reconcile();
                return new { userId = admin.Id, recoveryKey };
            }

            case "login":
            {
                if (_throttle.IsBlocked(out var blockedUntil))
                    throw new LoginFailure("too_many_attempts", $"Too many failed sign-ins. Try again after {blockedUntil:HH:mm:ss} UTC.");
                var r = _users.Authenticate(a.Str("username"), a.Str("password"));
                switch (r.Status)
                {
                    case AuthStatus.Success:
                        var s = _sessions.Create(r.User!);
                        return new { token = s.Token, user = ToDto(r.User!) };
                    case AuthStatus.Locked:
                        throw new LoginFailure("locked", $"Account locked until {r.LockedUntilUtc:u}.");
                    case AuthStatus.Disabled:
                        throw new LoginFailure("disabled", "Account is disabled.");
                    default:
                        _throttle.RecordFailure();
                        throw new LoginFailure("invalid_credentials", "Invalid username or password.");
                }
            }

            case "alerts.poll":
            {
                // Public on purpose: the popup has to work on the sign-in screen too. It only says which devices were just blocked.
                // afterId < 0 means "I have just started: tell me where you are, but do not replay anything".
                var after = a.OptLong("afterId") ?? -1;
                var stealth = _settings.Get(SettingKeys.StealthMode) == "1";   // stealth mode: devices are still blocked and logged, just no popup
                var items = after < 0 || _alerts is null || stealth
                    ? Array.Empty<DeviceBlockAlert>()
                    : _alerts.Since(after).ToArray();
                var latest = Math.Max(_alerts?.LatestId ?? 0, items.Length > 0 ? items[^1].Id : 0);
                return new
                {
                    latestId = latest,
                    alerts = items.Select(x => new { id = x.Id, timestampUtc = x.TimestampUtc, name = x.Name, className = x.ClassName,
                                                     vendorId = x.VendorId, productId = x.ProductId, reason = x.Reason }),
                };
            }

            case "notices.poll":
            {
                // Same contract as alerts.poll, for "the internet was blocked" notices. Stealth mode silences them too.
                var after = a.OptLong("afterId") ?? -1;
                var stealth = _settings.Get(SettingKeys.StealthMode) == "1";
                var items = after < 0 || _notices is null || stealth
                    ? Array.Empty<NetNotice>()
                    : _notices.Since(after).ToArray();
                var latest = Math.Max(_notices?.LatestId ?? 0, items.Length > 0 ? items[^1].Id : 0);
                return new { latestId = latest, notices = items.Select(x => new { id = x.Id, timestampUtc = x.TimestampUtc, text = x.Text }) };
            }

            case "status.public":
                return new { isBlocked = _unblock.GetStatus().IsBlocked, integrityAlert = _integrity.IsAlerting };

            case "recovery.reset":
            {
                if (_throttle.IsBlocked(out var until))
                    throw new LoginFailure("too_many_attempts", $"Too many failed attempts. Try again after {until:HH:mm:ss} UTC.");
                var r = _recovery.ResetAdminPassword(a.Str("recoveryKey"), a.Str("username"), a.Str("newPassword"));
                switch (r.Status)
                {
                    case RecoveryStatus.Ok:
                        return new { recoveryKey = r.NewRecoveryKey };
                    case RecoveryStatus.Locked:
                        throw new LoginFailure("locked", $"Recovery is locked until {r.LockedUntilUtc:u}.");
                    case RecoveryStatus.NotConfigured:
                        throw new LoginFailure("not_configured", "No recovery key has been set up.");
                    default:
                        _throttle.RecordFailure();
                        throw new LoginFailure("invalid_recovery_key", "The recovery key is not valid.");
                }
            }

            case "maintenance.begin":
            {
                // Called by the installer (upgrade/uninstall). Only a correct uninstall password opens the window.
                var r = _uninstall.Verify(a.Str("password"));
                if (r.Status is UninstallVerifyStatus.Ok or UninstallVerifyStatus.NotSet)
                {
                    _window.Begin();
                    _audit.Append(null, "maintenance.begin", $"open until {_window.OpenUntilUtc:O}");
                }
                return new { status = r.Status.ToString(), lockedUntilUtc = r.LockedUntilUtc };
            }

            case "uninstall.verify":
            {
                // Called by the MSI uninstall guard; lockout lives in UninstallPasswordService.
                var r = _uninstall.Verify(a.Str("password"));
                return new { status = r.Status.ToString(), lockedUntilUtc = r.LockedUntilUtc };
            }
        }

        // ---- everything below requires a valid session --------------------------------------------
        var session = _sessions.RequireRole(req.Token, Role.Viewer);
        var me = _userStore.GetById(session.UserId);
        if (me is not { IsActive: true }) { _sessions.Revoke(session.Token); throw new UnauthorizedAccessException("Account is no longer active."); }
        if (me.MustChangePassword && req.Command is not ("password.change" or "logout" or "me"))
            throw new UnauthorizedAccessException("Password change required.");

        switch (req.Command)
        {
            case "logout":
                _sessions.Revoke(session.Token);
                _audit.Append(session.UserId, "logout");
                return null;

            case "auth.verify":
                // Re-authentication before sensitive actions (e.g. unblock). Shares the login lockout counters.
                return new { ok = _users.Authenticate(me.Username, a.Str("password")).Status == AuthStatus.Success };

            case "me":
                return ToDto(me);

            case "password.change":
                _users.ChangePassword(session.UserId, a.Str("current"), a.Str("new"));
                return null;

            case "internet.status":
            {
                var net = Internet();
                var st = net.GetStatus();
                return new
                {
                    enabled = st.Enabled,
                    isBlocked = st.IsBlocked,
                    expiresAtUtc = st.ExpiresAtUtc,
                    remainingSeconds = st.Remaining?.TotalSeconds,
                    untilReboot = st.UntilReboot,
                    durationMinutes = net.GetDurationMinutes(),
                    maxMinutes = net.GetMaxMinutes(),
                };
            }

            case "internet.unblock":
            {
                _sessions.RequireRole(req.Token, Role.Operator);
                var untilReboot = a.OptBool("untilReboot") ?? false;
                if (untilReboot && session.Role != Role.Admin) throw new UnauthorizedAccessException("Only an Admin can unblock until reboot.");
                Reauthenticate(me, session, a, TotpPurpose.Internet);
                var s = Internet().Unblock(session.UserId, session.Role, a.OptInt("minutes"), untilReboot, operatorApproved: session.Role == Role.Operator);
                return new { expiresAtUtc = s.UntilReboot ? (DateTime?)null : s.ExpiresAtUtc, untilReboot = s.UntilReboot };
            }

            case "internet.block":
                // Blocking again is always safe, so an Operator needs no code for it.
                _sessions.RequireRole(req.Token, Role.Operator);
                Internet().BlockNow(session.UserId);
                return null;

            case "totp.status":
            {
                var set = _totp?.IsProvisioned ?? false;
                return new { provisioned = set, requiredForYou = set && session.Role == Role.Operator, periodSeconds = _totp?.PeriodSeconds ?? 0 };
            }

            case "system.load":
            {
                // Memory used by SAMP's own processes (service, monitor, tray app) and how full the machine's memory is. Read-only, for every role.
                long agent = 0; var count = 0; var parts = new List<string>();
                foreach (var (name, label) in new[] { ("SAMP.Service", "Service"), ("SAMP.Monitor", "Monitor"), ("SAMP", "App") })
                {
                    long sum = 0;
                    foreach (var p in System.Diagnostics.Process.GetProcessesByName(name))
                    {
                        try { sum += p.WorkingSet64; count++; } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                        finally { p.Dispose(); }
                    }
                    agent += sum;
                    if (sum > 0) parts.Add($"{label} {sum / (1024 * 1024)} MB");
                }
                var gc = GC.GetGCMemoryInfo();
                var total = gc.TotalAvailableMemoryBytes;
                return new { agentBytes = agent, processCount = count, systemTotalBytes = total, systemUsedBytes = gc.MemoryLoadBytes, breakdown = string.Join(" · ", parts) };
            }

            case "devices.recent":
                return DeviceActivity.Recent(_deviceLog, Math.Clamp(a.OptInt("limit") ?? 300, 1, 1000));

            case "status":
            {
                var st = _unblock.GetStatus();
                return new
                {
                    isBlocked = st.IsBlocked,
                    expiresAtUtc = st.ExpiresAtUtc,
                    remainingSeconds = st.Remaining?.TotalSeconds,
                    durationMinutes = _unblock.GetDurationMinutes(),
                    maxMinutes = _unblock.GetMaxMinutes(),
                    integrityAlert = _integrity.IsAlerting,
                    untilReboot = st.UntilReboot,
                    timeZoneId = _settings.Get(SettingKeys.TimeZoneId) ?? "",
                };
            }

            case "unblock":
            {
                _sessions.RequireRole(req.Token, Role.Operator);
                if ((a.OptBool("untilReboot") ?? false) && session.Role != Role.Admin) throw new UnauthorizedAccessException("Only an Admin can unblock until reboot.");
                Reauthenticate(me, session, a, TotpPurpose.Usb);
                var s = _unblock.Unblock(session.UserId, session.Role, a.OptInt("minutes"), a.OptBool("untilReboot") ?? false);
                return new { expiresAtUtc = s.UntilReboot ? (DateTime?)null : s.ExpiresAtUtc, untilReboot = s.UntilReboot };
            }

            case "block":
                _sessions.RequireRole(req.Token, Role.Operator);
                _unblock.BlockNow(session.UserId);
                return null;
        }

        // ---- Admin only ----------------------------------------------------------------------------
        _sessions.RequireRole(req.Token, Role.Admin);
        switch (req.Command)
        {
            case "users.list":
                return _userStore.List().Select(ToDto).ToList();

            case "users.create":
                return ToDto(_users.CreateUser(session.UserId, a.Str("username"), a.OptStr("displayName") ?? "", a.Str("password"),
                    ParseRole(a.Str("role")), a.OptBool("mustChangePassword") ?? true));

            case "users.setActive":
                _users.SetActive(session.UserId, a.Long("userId"), a.Bool("active"));
                return null;

            case "users.setRole":
                _users.SetRole(session.UserId, a.Long("userId"), ParseRole(a.Str("role")));
                return null;

            case "users.resetPassword":
                _users.ResetPassword(session.UserId, a.Long("userId"), a.Str("password"));
                return null;

            case "rules.list":
                return _rules.List(session.Role);

            case "rules.add":
                return new { id = _rules.Add(session.UserId, session.Role, a.Rule()) };

            case "rules.update":
                _rules.Update(session.UserId, session.Role, a.Rule());
                return null;

            case "rules.delete":
                _rules.Delete(session.UserId, session.Role, a.Long("id"));
                return null;

            case "settings.get":
                return new
                {
                    durationMinutes = _unblock.GetDurationMinutes(),
                    maxMinutes = _unblock.GetMaxMinutes(),
                    externalLogPath = _maintenance.ExternalPath,
                    uninstallPasswordSet = _uninstall.IsSet,
                    retentionDays = _deviceLog.RetentionDays,
                    timeZoneId = _settings.Get(SettingKeys.TimeZoneId) ?? "",
                    stealthMode = _settings.Get(SettingKeys.StealthMode) == "1",
                };

            case "settings.setStealth":
            {
                var on = a.Bool("enabled");
                _settings.Set(SettingKeys.StealthMode, on ? "1" : "0");
                _audit.Append(session.UserId, "settings.stealth_mode", $"{(on ? "on" : "off")} - by {me.Username} ({me.Role})");
                return null;
            }

            // ---- decrypted, readable log export: Admin only (this section of the switch), password required to start ----
            case "logs.export.start":
                RequirePassword(me, a);
                return new
                {
                    header = Export().Begin(session.Token, session.UserId, $"{me.Username} ({me.Role})",
                        new LogExportOptions(a.OptDate("fromUtc"), a.OptDate("toUtc"), a.OptBool("includeHeartbeats") ?? false)),
                };

            case "logs.export.page":
                return Export().Page(session.Token, a.Str("section"), a.OptLong("after") ?? 0, a.OptInt("limit"));

            case "logs.export.finish":
                return new { footer = Export().Finish(session.Token, a.OptLong("auditRecords") ?? 0, a.OptLong("deviceRecords") ?? 0, a.OptLong("skippedHeartbeats") ?? 0) };

            case "settings.setRetention":
            {
                var days = a.Int("days");
                if (days < LogRetention.MinDays || days > LogRetention.MaxDays)
                    throw new ArgumentOutOfRangeException("days", $"Keep logs for between {LogRetention.MinDays} and {LogRetention.MaxDays} days.");
                var before = _deviceLog.RetentionDays;
                _settings.Set(SettingKeys.LogRetentionDays, days.ToString());
                _deviceLog.RetentionDays = days;   // used by the next hourly clean-up
                _audit.Append(session.UserId, "settings.log_retention", $"{before} -> {days} days - by {me.Username} ({me.Role})");
                return null;
            }

            case "settings.setDuration":
                _unblock.SetDuration(session.UserId, session.Role, a.Int("minutes"), a.OptBool("applyToCurrent") ?? false);
                return null;

            case "settings.setMax":
                _unblock.SetMaxMinutes(session.UserId, session.Role, a.Int("minutes"));
                return null;

            case "settings.setExternalLogPath":
            {
                var path = a.OptStr("path")?.Trim() ?? "";
                if (path.Length > 0 && !Path.IsPathRooted(path)) throw new ArgumentException("External log path must be absolute.");
                _settings.Set(SettingKeys.ExternalLogPath, path);
                _audit.Append(session.UserId, "settings.external_log_path", path.Length == 0 ? "(cleared)" : path);
                return null;
            }

            case "internet.settings":
            {
                var net = Internet();
                return new
                {
                    enabled = net.IsEnabled,
                    durationMinutes = net.GetDurationMinutes(),
                    maxMinutes = net.GetMaxMinutes(),
                    allowedNetworks = net.GetAllowedNetworksText(),
                    defaultNetworks = NetworkRanges.DefaultText(),
                    builtInNetworks = string.Join(", ", NetworkRanges.BuiltInAllowed),
                    logWindowsTraffic = _settings.Get(SettingKeys.NetLogWindowsTraffic) == "1",
                };
            }

            case "internet.setLogWindows":
            {
                var on = a.Bool("enabled");
                _settings.Set(SettingKeys.NetLogWindowsTraffic, on ? "1" : "0");
                _audit.Append(session.UserId, "netlog.windows_traffic", on ? "recorded" : "hidden");
                return null;
            }

            case "internet.setEnabled":
                Internet().SetEnabled(session.UserId, session.Role, a.Bool("enabled"));
                return null;

            case "internet.setDuration":
                Internet().SetDuration(session.UserId, session.Role, a.Int("minutes"), a.OptBool("applyToCurrent") ?? false);
                return null;

            case "internet.setMax":
                Internet().SetMaxMinutes(session.UserId, session.Role, a.Int("minutes"));
                return null;

            case "internet.setNetworks":
                Internet().SetAllowedNetworks(session.UserId, session.Role, a.OptStr("networks"));
                return null;

            case "totp.provision":
                RequirePassword(me, a);
                TotpSvc().Provision(session.UserId, a.Str("secret"), a.OptInt("periodSeconds") ?? Totp.DefaultPeriodSeconds, a.OptStr("code"), "admin");
                return null;

            case "totp.clear":
                RequirePassword(me, a);
                TotpSvc().Clear(session.UserId);
                return null;

            case "settings.setTimeZone":
            {
                // Display only: timestamps are always stored in UTC. Empty = use the machine's own time zone.
                var id = a.OptStr("id")?.Trim() ?? "";
                if (id.Length > 0)
                {
                    try { TimeZoneInfo.FindSystemTimeZoneById(id); }
                    catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException)
                    { throw new ArgumentException("Unknown time zone."); }
                }
                _settings.Set(SettingKeys.TimeZoneId, id);
                _audit.Append(session.UserId, "settings.timezone", id.Length == 0 ? "(system default)" : id);
                return null;
            }

            case "audit.query":
            {
                // The row carries the account id; the page needs a name. Resolved here, once per person.
                var names = new Dictionary<long, string>();
                string NameOf(long id) => names.TryGetValue(id, out var n) ? n : names[id] = _userStore.GetById(id)?.Username ?? $"user #{id}";
                return _audit.Query(Math.Clamp(a.OptInt("limit") ?? 200, 1, 2000))
                    .Select(e => new { e.Id, e.TimestampUtc, e.UserId, userName = e.UserId is { } id ? NameOf(id) : "System", e.Action, e.Details })
                    .ToList();
            }

            case "audit.verify":
                return _audit.Verify();

            case "integrity.get":
                return new { alerting = _integrity.IsAlerting, details = _integrity.Details };

            case "integrity.acknowledge":
                _integrity.Acknowledge(session.UserId);
                return null;

            case "devicelog.query":
                return _deviceLog.Query(a.OptDate("fromUtc"), a.OptDate("toUtc"), Math.Clamp(a.OptInt("limit") ?? 200, 1, 5000), [NetFlowRecorder.EventType]);   // flows have their own page; a minute of them would bury the device events

            case "netlog.query":
                return NetworkActivity.Recent(_deviceLog, a.OptDate("fromUtc"), a.OptDate("toUtc"), Math.Clamp(a.OptInt("limit") ?? 300, 1, 5000), a.OptStr("kind"));

            case "netlog.status":
            {
                var c = _capture?.Snapshot() ?? ("unavailable", "", 0, 0L, (DateTime?)null);
                return new { state = c.Item1, detail = c.Item2, adapters = c.Item3, dropped = c.Item4, lastFlushUtc = c.Item5 };
            }

            case "devicelog.verify":
                return _deviceLog.Verify();

            case "uninstall.change":
            {
                // Either the current uninstall password, or a fresh re-entry of this Admin's login password.
                var adminPassword = a.OptStr("adminPassword");
                var reauth = false;
                if (adminPassword != null)
                    reauth = _users.Authenticate(me.Username, adminPassword).Status == AuthStatus.Success;
                _uninstall.Change(session, a.OptStr("current"), a.Str("new"), reauth);
                return null;
            }

            default:
                throw new ArgumentException($"Unknown command '{req.Command}'.");
        }
    }

    private static Role ParseRole(string s) =>
        Enum.TryParse<Role>(s, true, out var r) ? r : throw new ArgumentException($"Unknown role '{s}'.");

    private static UserDto ToDto(User u) =>
        new(u.Id, u.Username, u.DisplayName, u.Role.ToString(), u.IsActive, u.MustChangePassword, u.LockedUntilUtc, u.LastLoginUtc);

    /// <summary>Login failures are normal responses, not internal errors.</summary>
    private sealed class LoginFailure(string code, string message) : Exception(message)
    {
        public string Code { get; } = code;
    }
}

public readonly struct Args(JsonElement? root)
{
    private JsonElement? Get(string name) =>
        root is { ValueKind: JsonValueKind.Object } r && r.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null ? v : null;

    public string Str(string name) => OptStr(name) ?? throw new ArgumentException($"'{name}' is required.");
    public string? OptStr(string name) => Get(name) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;
    public int Int(string name) => OptInt(name) ?? throw new ArgumentException($"'{name}' is required.");
    public int? OptInt(string name) => Get(name) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt32(out var i) ? i : null;
    public long? OptLong(string name) => Get(name) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt64(out var l) ? l : null;
    public long Long(string name) => Get(name) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt64(out var l) ? l : throw new ArgumentException($"'{name}' is required.");
    public bool Bool(string name) => OptBool(name) ?? throw new ArgumentException($"'{name}' is required.");
    public bool? OptBool(string name) => Get(name) is { } v && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
    public DateTime? OptDate(string name) => OptStr(name) is { } s ? DateTime.Parse(s, null, System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime() : null;

    public T Obj<T>(string name) =>
        Get(name) is { } v ? v.Deserialize<T>(IpcJson.Options) ?? throw new ArgumentException($"'{name}' is invalid.") : throw new ArgumentException($"'{name}' is required.");

    public BlockRule Rule() => new()
    {
        Id = OptInt("id") ?? 0,
        Name = Str("name"),
        Enabled = OptBool("enabled") ?? true,
        Action = Enum.TryParse<RuleAction>(Str("action"), true, out var ac) ? ac : throw new ArgumentException("Unknown action."),
        MatchType = Enum.TryParse<BlockMatchType>(Str("matchType"), true, out var mt) ? mt : throw new ArgumentException("Unknown match type."),
        Value = Str("value"),
        Scope = Enum.TryParse<RuleScope>(OptStr("scope") ?? "Always", true, out var sc) ? sc : throw new ArgumentException("Unknown scope."),
        Note = OptStr("note"),
        DontLog = OptBool("dontLog") ?? false,
    };
}
