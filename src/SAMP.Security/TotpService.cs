using System.Globalization;
using SAMP.Core;

namespace SAMP.Security;

public enum TotpStatus { Ok, Wrong, Replay, Locked, NotProvisioned }

public sealed record TotpResult(TotpStatus Status, DateTime? LockedUntilUtc = null);

/// <summary>What a code is being used for. Each purpose accepts a given code once, so one code can open USB and the internet but not twice.</summary>
public enum TotpPurpose { Usb, Internet, Enrol }

/// <summary>
/// The shared "IT unlock code". One secret is installed on every machine; the IT Admin's authenticator app shows the code and an
/// Operator types it in to unblock. The secret is held machine-protected (DPAPI in production) and is never sent to a screen again.
/// </summary>
public sealed class TotpService
{
    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    private readonly ISettingsStore _settings;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<byte[], byte[]> _protect;
    private readonly Func<byte[], byte[]> _unprotect;
    private readonly object _lock = new();

    public TotpService(ISettingsStore settings, IAuditLog audit, IClock clock, Func<byte[], byte[]> protect, Func<byte[], byte[]> unprotect)
    {
        _settings = settings; _audit = audit; _clock = clock; _protect = protect; _unprotect = unprotect;
    }

    public bool IsProvisioned => !string.IsNullOrEmpty(_settings.Get(SettingKeys.TotpSecret));

    public int PeriodSeconds =>
        int.TryParse(_settings.Get(SettingKeys.TotpPeriodSeconds), out var p) && p is >= Totp.MinPeriodSeconds and <= Totp.MaxPeriodSeconds
            ? p : Totp.DefaultPeriodSeconds;

    /// <summary>
    /// Stores the shared secret. Admins prove they set the app up correctly by typing the code it shows
    /// (<paramref name="confirmCode"/>); the installer import has no such step.
    /// </summary>
    public void Provision(long? actingUserId, string base32, int periodSeconds, string? confirmCode, string source)
    {
        var secret = Totp.FromBase32(base32);
        if (secret is null || secret.Length < Totp.MinSecretBytes)
            throw new ArgumentException("That is not a valid key. It should be at least 16 letters and digits (A-Z, 2-7).");
        if (periodSeconds is < Totp.MinPeriodSeconds or > Totp.MaxPeriodSeconds)
            throw new ArgumentException($"The code period must be between {Totp.MinPeriodSeconds} and {Totp.MaxPeriodSeconds} seconds.");

        long? confirmedStep = null;
        if (source == "admin")
        {
            confirmedStep = Totp.Match(secret, confirmCode, _clock.UtcNow, periodSeconds);
            if (confirmedStep is null)
                throw new ArgumentException("The code does not match this key. Check the code in your authenticator app and the key you entered.");
        }

        lock (_lock)
        {
            _settings.Set(SettingKeys.TotpSecret, Convert.ToBase64String(_protect(secret)));
            _settings.Set(SettingKeys.TotpPeriodSeconds, periodSeconds.ToString(CultureInfo.InvariantCulture));
            foreach (var p in Enum.GetValues<TotpPurpose>()) _settings.Set(LastStepKey(p), "-1");
            // the code just used to confirm must not also unlock something
            if (confirmedStep is { } s) _settings.Set(LastStepKey(TotpPurpose.Usb), s.ToString(CultureInfo.InvariantCulture));
            if (confirmedStep is { } s2) _settings.Set(LastStepKey(TotpPurpose.Internet), s2.ToString(CultureInfo.InvariantCulture));
            _settings.Set(SettingKeys.TotpFailedAttempts, "0");
            _settings.Set(SettingKeys.TotpLockedUntilUtc, "");
        }
        _audit.Append(actingUserId, "totp.provisioned", $"{source}, period {periodSeconds}s");
    }

    public void Clear(long actingUserId)
    {
        lock (_lock)
        {
            _settings.Set(SettingKeys.TotpSecret, "");
            _settings.Set(SettingKeys.TotpFailedAttempts, "0");
            _settings.Set(SettingKeys.TotpLockedUntilUtc, "");
        }
        _audit.Append(actingUserId, "totp.cleared");
    }

    /// <summary>Checks a code typed by an Operator. A correct code is consumed for that purpose.</summary>
    public TotpResult Verify(string? code, TotpPurpose purpose, long? userId = null)
    {
        lock (_lock)
        {
            var raw = _settings.Get(SettingKeys.TotpSecret);
            if (string.IsNullOrEmpty(raw)) return new TotpResult(TotpStatus.NotProvisioned);

            var now = _clock.UtcNow;
            var lockedRaw = _settings.Get(SettingKeys.TotpLockedUntilUtc);
            if (!string.IsNullOrEmpty(lockedRaw) &&
                DateTime.TryParse(lockedRaw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var until) && until > now)
                return new TotpResult(TotpStatus.Locked, until);

            var secret = _unprotect(Convert.FromBase64String(raw));
            var step = Totp.Match(secret, code, now, PeriodSeconds);
            if (step is null)
            {
                var failures = (int.TryParse(_settings.Get(SettingKeys.TotpFailedAttempts), out var f) ? f : 0) + 1;
                if (failures >= MaxFailedAttempts)
                {
                    var lockedUntil = now + LockoutDuration;
                    _settings.Set(SettingKeys.TotpFailedAttempts, "0");
                    _settings.Set(SettingKeys.TotpLockedUntilUtc, lockedUntil.ToString("O", CultureInfo.InvariantCulture));
                    _audit.Append(userId, "totp.locked", $"{purpose}: too many wrong codes");
                    return new TotpResult(TotpStatus.Wrong, null);
                }
                _settings.Set(SettingKeys.TotpFailedAttempts, failures.ToString(CultureInfo.InvariantCulture));
                _audit.Append(userId, "totp.failed", $"{purpose}: wrong code ({failures}/{MaxFailedAttempts})");
                return new TotpResult(TotpStatus.Wrong);
            }

            // Single use: a step at or below the last one accepted for this purpose is a replay (this also stops
            // winding the clock back to re-use a code that was valid earlier).
            var last = long.TryParse(_settings.Get(LastStepKey(purpose)), out var l) ? l : -1;
            if (step <= last)
            {
                _audit.Append(userId, "totp.replay", $"{purpose}: code already used");
                return new TotpResult(TotpStatus.Replay);
            }

            _settings.Set(LastStepKey(purpose), step.Value.ToString(CultureInfo.InvariantCulture));
            _settings.Set(SettingKeys.TotpFailedAttempts, "0");
            return new TotpResult(TotpStatus.Ok);
        }
    }

    private static string LastStepKey(TotpPurpose p) => SettingKeys.TotpLastStepPrefix + p.ToString().ToLowerInvariant();
}
