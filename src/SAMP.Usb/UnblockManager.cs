using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// Owns the unblock window. Fail-secure: any inconsistency (expiry, clock rollback, drift) leads to Blocked.
/// Driven by the watchdog (<see cref="Tick"/> every ~30 s) and <see cref="Reconcile"/> at start/resume.
/// </summary>
public sealed class UnblockManager
{
    public const int DefaultMinutes = 120;
    public const int MinMinutes = 5;
    public const int DefaultMaxMinutes = 1440;
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromMinutes(2);
    /// <summary>The service writes a heartbeat every ~30 s; a longer silence means the PC was shut down (Fast Startup does not reset uptime).</summary>
    private static readonly TimeSpan RebootGap = TimeSpan.FromMinutes(3);

    private readonly IUnblockSessionStore _sessions;
    private readonly IBlockRuleStore _rules;
    private readonly IUsbBlocker _blocker;
    private readonly IDeviceController _devices;
    private readonly ISettingsStore _settings;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly object _lock = new();
    private DateTime? _lastTickWall;
    private readonly IDeviceBlockNotifier? _notifier;
    private readonly Func<long, string?>? _describeUser;

    /// <summary>Who did it, for the audit log: "oper (Operator)", or "user #7" when that account no longer exists, or "the system" for automatic actions.</summary>
    private string Who(long? userId) => userId is { } id ? _describeUser?.Invoke(id) ?? $"user #{id}" : "the system";
    private const int MaxReviveAttempts = 3;
    private readonly Dictionary<string, int> _reviveAttempts = new(StringComparer.OrdinalIgnoreCase);
    private bool _enforcementPending;       // some device could not be switched; the watchdog tries again
    private string? _lastEnforcementError;  // so the same failure is logged once, not every 30 s
    private readonly Func<DateTime> _bootTimeUtc;

    public UnblockManager(IUnblockSessionStore sessions, IBlockRuleStore rules, IUsbBlocker blocker, IDeviceController devices,
        ISettingsStore settings, IAuditLog audit, IClock clock, Func<DateTime>? bootTimeUtc = null, IDeviceBlockNotifier? notifier = null, Func<long, string?>? describeUser = null)
    {
        _sessions = sessions; _rules = rules; _blocker = blocker; _devices = devices;
        _settings = settings; _audit = audit; _clock = clock; _notifier = notifier; _describeUser = describeUser;
        _bootTimeUtc = bootTimeUtc ?? (() => clock.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
    }

    // ---- settings --------------------------------------------------------------------------------

    public int GetMaxMinutes() => ReadInt(SettingKeys.MaxUnblockMinutes, DefaultMaxMinutes);

    public int GetDurationMinutes() => Math.Min(ReadInt(SettingKeys.UnblockDurationMinutes, DefaultMinutes), GetMaxMinutes());

    /// <summary>Admin only. Applies to new sessions; optionally caps the running one (never extends it).</summary>
    public void SetDuration(long actingUserId, Role role, int minutes, bool applyToCurrentSession = false)
    {
        RequireAdmin(role);
        if (minutes < MinMinutes || minutes > GetMaxMinutes())
            throw new ArgumentOutOfRangeException(nameof(minutes), $"Duration must be between {MinMinutes} and {GetMaxMinutes()} minutes.");
        lock (_lock)
        {
            var old = GetDurationMinutes();
            _settings.Set(SettingKeys.UnblockDurationMinutes, minutes.ToString());
            _audit.Append(actingUserId, "settings.unblock_duration", $"{old} -> {minutes} min");
            if (applyToCurrentSession && _sessions.GetActive() is { UntilReboot: false } a)
            {
                var capped = a.UnblockedAtUtc.AddMinutes(minutes);
                if (capped < a.ExpiresAtUtc) _sessions.SetExpiry(a.Id, capped);
            }
        }
    }

    public void SetMaxMinutes(long actingUserId, Role role, int minutes)
    {
        RequireAdmin(role);
        if (minutes < MinMinutes || minutes > 24 * 60) throw new ArgumentOutOfRangeException(nameof(minutes));
        _settings.Set(SettingKeys.MaxUnblockMinutes, minutes.ToString());
        if (GetDurationMinutes() > minutes) _settings.Set(SettingKeys.UnblockDurationMinutes, minutes.ToString());
        _audit.Append(actingUserId, "settings.max_unblock", $"{minutes} min");
    }

    // ---- commands --------------------------------------------------------------------------------

    public UnblockSession Unblock(long userId, Role role, int? requestedMinutes = null, bool untilReboot = false)
    {
        if (role < Role.Operator) throw new UnauthorizedAccessException("Operator role required.");
        if (untilReboot && role != Role.Admin) throw new UnauthorizedAccessException("Only an Admin can unblock until reboot.");
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_sessions.GetActive() is { } active && now < active.ExpiresAtUtc)
                throw new InvalidOperationException("USB storage is already unblocked. Block it first to start a new window.");

            var configured = GetDurationMinutes();
            var minutes = role == Role.Admin ? requestedMinutes ?? configured : configured;   // only Admins choose; everyone else gets the Policy setting
            var limit = role == Role.Admin ? GetMaxMinutes() : configured;
            if (!untilReboot && (minutes < MinMinutes || minutes > limit))
                throw new ArgumentOutOfRangeException(nameof(requestedMinutes), $"Duration must be between {MinMinutes} and {limit} minutes.");

            _reviveAttempts.Clear();
            var s = new UnblockSession
            {
                UserId = userId,
                UnblockedAtUtc = now,
                ExpiresAtUtc = untilReboot ? UnblockSession.UntilRebootExpiry : now.AddMinutes(minutes),
                LastSeenUtc = now,
            };
            s.Id = _sessions.Add(s);
            try
            {
                ApplyState(globalBlocked: false);
            }
            catch
            {
                _sessions.End(s.Id, now, "apply_failed");
                TryBlock();
                throw;
            }
            _lastTickWall = now;
            _audit.Append(userId, "usb.unblock", (untilReboot ? "until reboot" : $"{minutes} min, expires {s.ExpiresAtUtc:O}") + $" - by {Who(userId)}");
            return s;
        }
    }

    public void BlockNow(long? userId, string reason = "manual")
    {
        lock (_lock)
        {
            var open = _sessions.GetActive();
            if (open is { } a) _sessions.End(a.Id, _clock.UtcNow, reason);
            try { ApplyState(globalBlocked: true); }
            finally
            {
                // who blocked, and (when there was one) whose unblock window they ended
                _audit.Append(userId, "usb.block", $"{reason} - by {Who(userId)}" + (open is null ? "" : $"; ended the unblock opened by {Who(open.UserId)}"));
            }
        }
    }

    /// <summary>Watchdog tick: expiry, clock rollback, and policy drift.</summary>
    public void Tick()
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            var active = _sessions.GetActive();
            var rolledBack = _lastTickWall is { } last && now < last - ClockTolerance;

            if (active != null)
            {
                if (rolledBack || now < active.LastSeenUtc - ClockTolerance)
                    EndAndBlock(active, now, "tamper_clock", "tamper.clock_rollback", $"now={now:O}");
                else if (now >= active.ExpiresAtUtc)
                    EndAndBlock(active, now, "expired", "usb.autoblock", $"expired {active.ExpiresAtUtc:O}");
                else
                {
                    _sessions.Touch(active.Id, now);
                    ReviveStuckDevices();
                }
            }
            else if (!SafeIsGloballyBlocked())
            {
                ApplyState(globalBlocked: true);
                _audit.Append(null, "tamper.drift", "USB policy was unblocked without an active session; re-blocked");
            }
            else if (_enforcementPending)
            {
                try { ApplyState(globalBlocked: true); }
                catch (InvalidOperationException) { /* still failing: stays pending, already logged */ }
            }
            _lastTickWall = now;
        }
    }

    /// <summary>On service start / resume: re-derive state from the persisted session and assert it.</summary>
    public void Reconcile()
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            var active = _sessions.GetActive();
            if (active == null)
            {
                ApplyState(globalBlocked: true);
            }
            else if (now < active.LastSeenUtc - ClockTolerance)
            {
                EndAndBlock(active, now, "tamper_clock", "tamper.clock_rollback", $"at reconcile now={now:O}");
            }
            else if (active.UntilReboot && (_bootTimeUtc() > active.UnblockedAtUtc + ClockTolerance || now - active.LastSeenUtc > RebootGap))
            {
                EndAndBlock(active, now, "reboot", "usb.autoblock", "unblock until reboot ended: the PC restarted");
            }
            else if (now >= active.ExpiresAtUtc)
            {
                EndAndBlock(active, now, "expired", "usb.autoblock", "expired while service was not running");
            }
            else
            {
                ApplyState(globalBlocked: false);
                _sessions.Touch(active.Id, now);
                _audit.Append(null, "service.reconcile", $"session {active.Id} resumed, expires {active.ExpiresAtUtc:O}");
            }
            _lastTickWall = now;
        }
    }

    /// <summary>Re-applies policy after rules change.</summary>
    public void ReapplyRules()
    {
        lock (_lock) ApplyState(IsGloballyBlockedNow());
    }

    public UnblockStatus GetStatus()
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_sessions.GetActive() is { } a && now < a.ExpiresAtUtc)
                return a.UntilReboot
                    ? new UnblockStatus(false, a.Id, null, null, a.UserId, UntilReboot: true)
                    : new UnblockStatus(false, a.Id, a.ExpiresAtUtc, a.ExpiresAtUtc - now, a.UserId);
            return new UnblockStatus(true, null, null, null);
        }
    }

    /// <summary>Decision for a device that just arrived (hot-plug).</summary>
    public DeviceEvaluation EvaluateDevice(DeviceInfo device)
    {
        lock (_lock) return RuleEvaluator.Evaluate(device, _rules.List(), IsGloballyBlockedNow());
    }

    // ---- internals -------------------------------------------------------------------------------

    /// <summary>If the OS state cannot be read, assume it is not blocked so the policy is re-applied (fail-secure).</summary>
    private bool SafeIsGloballyBlocked()
    {
        try { return _blocker.IsGloballyBlocked(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private bool IsGloballyBlockedNow() =>
        !(_sessions.GetActive() is { } a && _clock.UtcNow < a.ExpiresAtUtc);

    private void EndAndBlock(UnblockSession s, DateTime now, string endReason, string auditAction, string details)
    {
        _sessions.End(s.Id, now, endReason);
        try { ApplyState(globalBlocked: true); }
        finally { _audit.Append(null, auditAction, $"{details} (the unblock was by {Who(s.UserId)})"); }   // recorded even when one device could not be switched off
    }

    /// <summary>
    /// Sets the OS policy and then every attached device to match it. One device that cannot be switched does not stop the others:
    /// the failures are collected, logged once, retried by the watchdog, and reported to the caller at the end.
    /// </summary>
    private void ApplyState(bool globalBlocked)
    {
        var rules = _rules.List();
        _blocker.Apply(globalBlocked, rules);
        var failures = new List<string>();
        foreach (var d in _devices.Enumerate())
        {
            if (d.InstanceId == null) continue;
            try { Enforce(d, RuleEvaluator.Evaluate(d, rules, globalBlocked), rules); }
            catch (Exception e) when (e is InvalidOperationException or TimeoutException or ArgumentException)
            {
                failures.Add($"{(string.IsNullOrWhiteSpace(d.Name) ? d.InstanceId : d.Name.Trim())}: {e.Message}");
            }
        }

        _enforcementPending = failures.Count > 0;
        if (failures.Count == 0) { _lastEnforcementError = null; return; }
        var summary = $"{failures.Count} device(s) could not be switched: " + string.Join(" | ", failures);
        if (summary != _lastEnforcementError)
        {
            _lastEnforcementError = summary;
            _audit.Append(null, "enforcement.error", summary.Length > 500 ? summary[..500] : summary);
        }
        throw new InvalidOperationException(summary);
    }

    private void Enforce(DeviceInfo d, DeviceEvaluation evaluation, IReadOnlyList<BlockRule> rules)
    {
        var id = d.InstanceId!;
        if (evaluation.Decision == DeviceDecision.Allow)
        {
            if (!d.Enabled) _devices.SetEnabled(id, true);        // switched off by SAMP earlier
            else if (NeedsRevival(d, rules)) TryRevive(d);        // refused its driver while blocked; bring it back without a replug
            return;
        }

        // Blocked. A device that is already not working (no driver, disabled) needs nothing more; only a working one is switched off.
        if (!d.IsRunning) return;
        _devices.SetEnabled(id, false);
        _notifier?.DeviceBlocked(d, evaluation.Reason);
    }

    /// <summary>
    /// A device that was left without a driver by the install restriction, and that SAMP's policy would now allow. Limited to devices
    /// SAMP is responsible for (mass storage, or a device a blocking rule names), so unrelated broken hardware is left alone.
    /// </summary>
    private static bool NeedsRevival(DeviceInfo d, IReadOnlyList<BlockRule> rules) =>
        d.NeedsDriver && (d.IsMassStorage || rules.Any(r => r.Enabled && r.Action == RuleAction.Block && RuleEvaluator.Matches(r, d)));

    /// <summary>A rule says "don't log" for this device: nothing about it may reach the log, including the audit lines that mirror into it.</summary>
    private bool QuietDevice(DeviceInfo d) => RuleEvaluator.ShouldSkipLog(d, _rules.List(), IsGloballyBlockedNow());

    private void TryRevive(DeviceInfo d)
    {
        var id = d.InstanceId!;
        _reviveAttempts.TryGetValue(id, out var tried);
        if (tried >= MaxReviveAttempts) return;           // do not keep poking a device that will not come back
        _reviveAttempts[id] = tried + 1;
        var label = string.IsNullOrWhiteSpace(d.Name) ? id : d.Name.Trim();
        try
        {
            _devices.Revive(id);
            if (!QuietDevice(d)) _audit.Append(null, "device.revived", $"{label}: asked Windows to install its driver now that USB is allowed");
        }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException or ArgumentException)
        {
            if (!QuietDevice(d)) _audit.Append(null, "device.revive_failed", $"{label}: {e.Message}");
        }
    }

    /// <summary>While a window is open: a stick plugged in before the unblock (or refused for any other reason) is brought back.</summary>
    private void ReviveStuckDevices()
    {
        try
        {
            var rules = _rules.List();
            foreach (var d in _devices.Enumerate())
                if (d.InstanceId != null && NeedsRevival(d, rules) &&
                    RuleEvaluator.Evaluate(d, rules, globalBlocked: false).Decision == DeviceDecision.Allow)
                    TryRevive(d);
        }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException or System.Management.ManagementException) { /* next tick */ }
    }

    /// <summary>What happened to a device that has just been plugged in.</summary>
    public sealed record ArrivalOutcome(DeviceEvaluation Evaluation, bool Blocked, string? Error, bool SkipLog = false);

    /// <summary>False when a rule says "don't log" for this device (used for arrivals, removals and the start-up snapshot alike).</summary>
    public bool ShouldLog(DeviceInfo device)
    {
        lock (_lock) return !RuleEvaluator.ShouldSkipLog(device, _rules.List(), IsGloballyBlockedNow());
    }

    /// <summary>
    /// The one place a hot-plugged device is judged and acted on. Blocked means the device is not usable: SAMP switched it off just now,
    /// or Windows had already refused its driver. Allowed devices that were left without a driver are brought back.
    /// </summary>
    public ArrivalOutcome HandleArrival(DeviceInfo device)
    {
        lock (_lock)
        {
            var rules = _rules.List();
            var eval = RuleEvaluator.Evaluate(device, rules, IsGloballyBlockedNow());
            string? error = null;
            try
            {
                if (eval.Decision == DeviceDecision.Block)
                {
                    if (device.InstanceId != null && device.IsRunning) _devices.SetEnabled(device.InstanceId, false);
                }
                else if (device.InstanceId != null)
                {
                    if (!device.Enabled) _devices.SetEnabled(device.InstanceId, true);
                    else if (NeedsRevival(device, rules)) TryRevive(device);
                }
            }
            catch (Exception e) when (e is InvalidOperationException or TimeoutException or ArgumentException)
            {
                error = e.Message;
            }
            return new ArrivalOutcome(eval, eval.Decision == DeviceDecision.Block && error == null, error,
                SkipLog: RuleEvaluator.ShouldSkipLog(device, rules, IsGloballyBlockedNow()));
        }
    }

    private void TryBlock()
    {
        try { ApplyState(globalBlocked: true); } catch { /* best effort; watchdog will retry */ }
    }

    private int ReadInt(string key, int fallback) =>
        int.TryParse(_settings.Get(key), out var v) && v > 0 ? v : fallback;

    private static void RequireAdmin(Role role)
    {
        if (role != Role.Admin) throw new UnauthorizedAccessException("Admin role required.");
    }
}
