using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// Owns the "block internet" window, the same way <see cref="UnblockManager"/> owns the USB one: blocked unless an Admin has opened a
/// timed window (or "until reboot"); expiry, clock rollback and tampering all lead back to blocked. Only Admins can change anything.
/// The feature is off until an Admin turns it on, so installing SAMP never cuts a machine off by surprise.
/// </summary>
public sealed class InternetAccessManager
{
    public const int DefaultMinutes = 120;
    public const int MinMinutes = 5;
    public const int DefaultMaxMinutes = 1440;
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromMinutes(2);
    /// <summary>The watchdog ticks every ~30 s; a longer silence means the PC was shut down (Fast Startup does not reset uptime).</summary>
    private static readonly TimeSpan RebootGap = TimeSpan.FromMinutes(3);

    private readonly IUnblockSessionStore _sessions;
    private readonly INetworkBlocker _blocker;
    private readonly ISettingsStore _settings;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<DateTime> _bootTimeUtc;
    private readonly Func<long, string?>? _describeUser;
    private readonly Action<string>? _onBlocked;

    /// <summary>Tells the person at the PC (through the app's Windows notification) that the internet has just been blocked. Never throws.</summary>
    private void NotifyBlocked(string text)
    {
        try { _onBlocked?.Invoke(text); } catch (Exception e) when (e is InvalidOperationException or IOException) { /* a notice must never break enforcement */ }
    }

    /// <summary>Who did it, for the audit log: "oper (Operator)", "user #7" if that account is gone, or "the system" for automatic actions.</summary>
    private string Who(long? userId) => userId is { } id ? _describeUser?.Invoke(id) ?? $"user #{id}" : "the system";
    private readonly object _lock = new();
    private DateTime? _lastTickWall;

    public InternetAccessManager(IUnblockSessionStore sessions, INetworkBlocker blocker, ISettingsStore settings, IAuditLog audit, IClock clock,
        Func<DateTime>? bootTimeUtc = null, Func<long, string?>? describeUser = null, Action<string>? onBlocked = null)
    {
        _onBlocked = onBlocked;
        _sessions = sessions; _blocker = blocker; _settings = settings; _audit = audit; _clock = clock; _describeUser = describeUser;
        _bootTimeUtc = bootTimeUtc ?? (() => clock.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
    }

    // ---- settings --------------------------------------------------------------------------------

    public bool IsEnabled => _settings.Get(SettingKeys.InternetControlEnabled) == "1";

    public int GetMaxMinutes() => ReadInt(SettingKeys.InternetMaxMinutes, DefaultMaxMinutes);

    public int GetDurationMinutes() => Math.Min(ReadInt(SettingKeys.InternetDurationMinutes, DefaultMinutes), GetMaxMinutes());

    /// <summary>The networks that stay reachable while the internet is blocked, one per line (the private ranges until the Admin saves their own).</summary>
    public string GetAllowedNetworksText()
    {
        var saved = _settings.Get(SettingKeys.InternetAllowedNetworks);
        return string.IsNullOrWhiteSpace(saved) ? NetworkRanges.DefaultText() : saved;
    }

    public void SetEnabled(long actingUserId, Role role, bool enabled)
    {
        RequireAdmin(role);
        lock (_lock)
        {
            _settings.Set(SettingKeys.InternetControlEnabled, enabled ? "1" : "0");
            if (_sessions.GetActive() is { } a) _sessions.End(a.Id, _clock.UtcNow, enabled ? "reenabled" : "disabled");
            // Enabling blocks at once; disabling removes the rule. If the OS refuses, the setting stays as the Admin chose and the watchdog retries.
            ApplyState();
            _audit.Append(actingUserId, enabled ? "net.enabled" : "net.disabled", (enabled ? "internet is now blocked" : "no longer managed") + $" - by {Who(actingUserId)}");
        }
    }

    public void SetDuration(long actingUserId, Role role, int minutes, bool applyToCurrentSession = false)
    {
        RequireAdmin(role);
        if (minutes < MinMinutes || minutes > GetMaxMinutes())
            throw new ArgumentOutOfRangeException(nameof(minutes), $"Duration must be between {MinMinutes} and {GetMaxMinutes()} minutes.");
        lock (_lock)
        {
            var old = GetDurationMinutes();
            _settings.Set(SettingKeys.InternetDurationMinutes, minutes.ToString());
            _audit.Append(actingUserId, "settings.net_duration", $"{old} -> {minutes} min");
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
        _settings.Set(SettingKeys.InternetMaxMinutes, minutes.ToString());
        if (GetDurationMinutes() > minutes) _settings.Set(SettingKeys.InternetDurationMinutes, minutes.ToString());
        _audit.Append(actingUserId, "settings.net_max", $"{minutes} min");
    }

    /// <summary>Validates and saves the allowed networks, then re-applies the rule. An entry that cannot be read rejects the whole list.</summary>
    public void SetAllowedNetworks(long actingUserId, Role role, string? text)
    {
        RequireAdmin(role);
        var parsed = NetworkRanges.Parse(text);
        if (parsed.Errors.Count > 0)
            throw new ArgumentException("These entries are not valid networks: " + string.Join(", ", parsed.Errors) +
                ". Use an address (10.1.2.3), a subnet (10.1.0.0/16) or a range (10.1.0.1-10.1.0.9).");
        lock (_lock)
        {
            // An empty list means "nothing extra is allowed" and is kept as such; the built-in local addresses are always allowed.
            _settings.Set(SettingKeys.InternetAllowedNetworks, string.Join(Environment.NewLine, parsed.Canonical));
            ApplyState();
            _audit.Append(actingUserId, "settings.net_networks", parsed.Canonical.Count == 0 ? "(none)" : string.Join(", ", parsed.Canonical));
        }
    }

    // ---- commands --------------------------------------------------------------------------------

    /// <param name="operatorApproved">Set by the service once an Operator's password and the IT unlock code have both been verified.
    /// Without it only an Admin may unblock. Operators get the configured duration only, and never "until reboot".</param>
    public UnblockSession Unblock(long userId, Role role, int? requestedMinutes = null, bool untilReboot = false, bool operatorApproved = false)
    {
        if (role != Role.Admin && !(role == Role.Operator && operatorApproved)) throw new UnauthorizedAccessException("Admin role required.");
        if (untilReboot && role != Role.Admin) throw new UnauthorizedAccessException("Only an Admin can unblock until reboot.");
        if (!IsEnabled) throw new InvalidOperationException("Internet control is switched off. Turn it on in Settings first.");
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_sessions.GetActive() is { } active && now < active.ExpiresAtUtc)
                throw new InvalidOperationException("The internet is already unblocked. Block it first to start a new window.");

            var minutes = role == Role.Admin ? requestedMinutes ?? GetDurationMinutes() : GetDurationMinutes();   // only Admins choose; everyone else gets the Policy setting
            var limit = role == Role.Admin ? GetMaxMinutes() : GetDurationMinutes();
            if (!untilReboot && (minutes < MinMinutes || minutes > limit))
                throw new ArgumentOutOfRangeException(nameof(requestedMinutes), $"Duration must be between {MinMinutes} and {limit} minutes.");

            var s = new UnblockSession
            {
                UserId = userId,
                UnblockedAtUtc = now,
                ExpiresAtUtc = untilReboot ? UnblockSession.UntilRebootExpiry : now.AddMinutes(minutes),
                LastSeenUtc = now,
            };
            s.Id = _sessions.Add(s);
            try { ApplyState(); }
            catch
            {
                _sessions.End(s.Id, now, "apply_failed");
                TryBlock();
                throw;
            }
            _lastTickWall = now;
            _audit.Append(userId, "net.unblock", (untilReboot ? "until reboot" : $"{minutes} min, expires {s.ExpiresAtUtc:O}") + $" - by {Who(userId)}");
            return s;
        }
    }

    public void BlockNow(long? userId, string reason = "manual")
    {
        lock (_lock)
        {
            var open = _sessions.GetActive();
            if (open is { } a) _sessions.End(a.Id, _clock.UtcNow, reason);
            try { ApplyState(); NotifyBlocked(userId is null ? "The internet is now blocked." : "The internet has been blocked."); }
            finally
            {
                _audit.Append(userId, "net.block", $"{reason} - by {Who(userId)}" + (open is null ? "" : $"; ended the unblock opened by {Who(open.UserId)}"));
            }
        }
    }

    /// <summary>Watchdog tick: expiry, clock rollback, reboot and tampering with the rule.</summary>
    public void Tick()
    {
        lock (_lock)
        {
            if (!IsEnabled) { _lastTickWall = _clock.UtcNow; return; }
            var now = _clock.UtcNow;
            var active = _sessions.GetActive();
            var rolledBack = _lastTickWall is { } last && now < last - ClockTolerance;

            if (active != null)
            {
                if (rolledBack || now < active.LastSeenUtc - ClockTolerance)
                    EndAndBlock(active, now, "tamper_clock", "tamper.net_clock", $"now={now:O}");
                else if (now >= active.ExpiresAtUtc)
                    EndAndBlock(active, now, "expired", "net.autoblock", $"expired {active.ExpiresAtUtc:O}");
                else
                    _sessions.Touch(active.Id, now);
            }
            else if (!SafeInSync(blocked: true))
            {
                ApplyState();
                NotifyBlocked("The internet block was restored: it had been changed without permission.");
                _audit.Append(null, "tamper.net_drift", "The internet block rule was missing or changed without an Admin unblock; restored");
            }
            _lastTickWall = now;
        }
    }

    /// <summary>On service start / resume: re-derive the state from the saved session and assert it.</summary>
    public void Reconcile()
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (!IsEnabled)
            {
                SafeRemoveRule();
                _lastTickWall = now;
                return;
            }
            var active = _sessions.GetActive();
            if (active == null)
            {
                ApplyState();
            }
            else if (now < active.LastSeenUtc - ClockTolerance)
            {
                EndAndBlock(active, now, "tamper_clock", "tamper.net_clock", $"at reconcile now={now:O}");
            }
            else if (active.UntilReboot && (_bootTimeUtc() > active.UnblockedAtUtc + ClockTolerance || now - active.LastSeenUtc > RebootGap))
            {
                EndAndBlock(active, now, "reboot", "net.autoblock", "unblock until reboot ended: the PC restarted");
            }
            else if (now >= active.ExpiresAtUtc)
            {
                EndAndBlock(active, now, "expired", "net.autoblock", "expired while service was not running");
            }
            else
            {
                ApplyState();
                _sessions.Touch(active.Id, now);
                _audit.Append(null, "service.net_reconcile", $"session {active.Id} resumed");
            }
            _lastTickWall = now;
        }
    }

    public InternetStatus GetStatus()
    {
        lock (_lock)
        {
            if (!IsEnabled) return new InternetStatus(false, false, null, null, false);
            var now = _clock.UtcNow;
            if (_sessions.GetActive() is { } a && now < a.ExpiresAtUtc)
                return a.UntilReboot
                    ? new InternetStatus(true, false, null, null, true, a.UserId)
                    : new InternetStatus(true, false, a.ExpiresAtUtc, a.ExpiresAtUtc - now, false, a.UserId);
            return new InternetStatus(true, true, null, null, false);
        }
    }

    // ---- internals -------------------------------------------------------------------------------

    private bool IsBlockedNow() => IsEnabled && !(_sessions.GetActive() is { } a && _clock.UtcNow < a.ExpiresAtUtc);

    private string BlockedAddresses() => NetworkRanges.BlockedFirewallString(NetworkRanges.Parse(GetAllowedNetworksText()).Ranges);

    /// <summary>Sets the OS to match the saved state. With nothing left to block (everything allowed) there is no rule.</summary>
    private void ApplyState()
    {
        var addresses = BlockedAddresses();
        _blocker.Apply(IsBlockedNow() && addresses.Length > 0, addresses);
    }

    private bool SafeInSync(bool blocked)
    {
        var addresses = BlockedAddresses();
        try { return _blocker.IsInSync(blocked && addresses.Length > 0, addresses); }
        catch (Exception e) when (e is InvalidOperationException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or IOException)
        {
            return false;   // cannot tell: assume it is not, so the rule gets re-applied
        }
    }

    private void SafeRemoveRule()
    {
        try { _blocker.Apply(false, ""); }
        catch (Exception e) when (e is InvalidOperationException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or IOException) { /* watchdog retries */ }
    }

    private void EndAndBlock(UnblockSession s, DateTime now, string endReason, string auditAction, string details)
    {
        _sessions.End(s.Id, now, endReason);
        ApplyState();
        NotifyBlocked(endReason switch
        {
            "expired" => "Internet access time is over: the internet is blocked again.",
            "reboot" => "The PC restarted: the internet is blocked again.",
            _ => "The internet is blocked again (a clock change was detected).",
        });
        _audit.Append(null, auditAction, $"{details} (the unblock was by {Who(s.UserId)})");
    }

    private void TryBlock()
    {
        try { ApplyState(); } catch { /* best effort; the watchdog will retry */ }
    }

    private int ReadInt(string key, int fallback) =>
        int.TryParse(_settings.Get(key), out var v) && v > 0 ? v : fallback;

    private static void RequireAdmin(Role role)
    {
        if (role != Role.Admin) throw new UnauthorizedAccessException("Admin role required.");
    }
}
