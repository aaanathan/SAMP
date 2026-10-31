using System.Text;
using SAMP.Core;
using SAMP.Security;

namespace SAMP.Tests;

public class TotpAlgorithmTests
{
    private static readonly byte[] Rfc = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]   // RFC 6238 appendix B, SHA-1, 8 digits, 30-second steps
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void Matches_the_published_test_vectors(long unixSeconds, string expected) =>
        Assert.Equal(expected, Totp.Code(Rfc, unixSeconds / 30, digits: 8));

    [Fact]
    public void Six_digit_codes_are_the_last_six_digits_of_the_eight_digit_ones() =>
        Assert.Equal("287082", Totp.Code(Rfc, 59 / 30));

    [Fact]
    public void Base32_round_trips_and_ignores_spacing_and_case()
    {
        var secret = Totp.NewSecret();
        var text = Totp.ToBase32(secret);
        Assert.Equal(32, text.Length);                                     // 160 bits -> 32 characters, no padding needed
        Assert.Equal(secret, Totp.FromBase32(text));
        Assert.Equal(secret, Totp.FromBase32(Totp.Grouped(text).ToLowerInvariant()));
        Assert.Equal(Rfc, Totp.FromBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")); // the RFC secret as authenticator apps show it
        Assert.Null(Totp.FromBase32("not*base32!"));
        Assert.Null(Totp.FromBase32("   "));
    }

    [Fact]
    public void The_qr_link_carries_the_key_period_and_digits()
    {
        var uri = Totp.OtpAuthUri("SAMP", "IT Unlock", "ABCDEFGHIJKLMNOP", 300);
        Assert.StartsWith("otpauth://totp/SAMP:IT%20Unlock?", uri);
        Assert.Contains("secret=ABCDEFGHIJKLMNOP", uri);
        Assert.Contains("period=300", uri);
        Assert.Contains("digits=6", uri);
        Assert.Contains("algorithm=SHA1", uri);
    }

    [Fact]
    public void A_five_minute_code_is_valid_until_the_next_rotation_plus_a_short_clock_tolerance()
    {
        const int period = 300;
        var step = 5_000_000L;
        var start = DateTime.UnixEpoch.AddSeconds(step * period);
        var code = Totp.Code(Rfc, step);

        Assert.Equal(step, Totp.Match(Rfc, code, start.AddSeconds(1), period));
        Assert.Equal(step, Totp.Match(Rfc, code, start.AddSeconds(150), period));
        Assert.Equal(step, Totp.Match(Rfc, code, start.AddSeconds(299), period));            // right up to the rotation
        Assert.Equal(step, Totp.Match(Rfc, code, start.AddSeconds(period + 20), period));    // 20 s after rotation: phone and PC may disagree slightly
        Assert.Null(Totp.Match(Rfc, code, start.AddSeconds(period + 60), period));           // but not a minute later
        Assert.Equal(step, Totp.Match(Rfc, code, start.AddSeconds(-20), period));            // phone a little ahead of the PC
        Assert.Null(Totp.Match(Rfc, code, start.AddSeconds(-120), period));
    }

    [Fact]
    public void Wrong_or_malformed_codes_never_match()
    {
        var now = DateTime.UnixEpoch.AddSeconds(5_000_000L * 300 + 10);
        var good = Totp.Code(Rfc, 5_000_000L);
        var wrong = good == "000000" ? "000001" : "000000";
        Assert.Null(Totp.Match(Rfc, wrong, now, 300));
        Assert.Null(Totp.Match(Rfc, "", now, 300));
        Assert.Null(Totp.Match(Rfc, null, now, 300));
        Assert.Null(Totp.Match(Rfc, good[..5], now, 300));
        Assert.Null(Totp.Match(Rfc, good + "0", now, 300));
        Assert.Null(Totp.Match(Rfc, "12 456", now, 300));
        Assert.Null(Totp.Match(Rfc, "１２３４５６", now, 300));                              // full-width digits are not digits
    }
}

public class TotpServiceTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly TotpService _t;
    private readonly byte[] _secret = Totp.NewSecret();
    private string Base32 => Totp.ToBase32(_secret);

    public TotpServiceTests() =>
        _t = new TotpService(_e.Settings, _e.Audit, _e.Clock, b => b.Select(x => (byte)(x ^ 0x5A)).ToArray(), b => b.Select(x => (byte)(x ^ 0x5A)).ToArray());

    public void Dispose() => _e.Dispose();

    private string CodeNow() => Totp.Code(_secret, Totp.StepAt(_e.Clock.UtcNow, 300));

    [Fact]
    public void Nothing_is_set_up_until_an_admin_or_the_installer_provides_the_key()
    {
        Assert.False(_t.IsProvisioned);
        Assert.Equal(TotpStatus.NotProvisioned, _t.Verify("123456", TotpPurpose.Usb).Status);
    }

    [Fact]
    public void An_admin_must_prove_the_app_shows_matching_codes_before_the_key_is_accepted()
    {
        Assert.Throws<ArgumentException>(() => _t.Provision(1, Base32, 300, "000000", "admin"));
        Assert.False(_t.IsProvisioned);
        Assert.Throws<ArgumentException>(() => _t.Provision(1, "short", 300, CodeNow(), "admin"));
        Assert.Throws<ArgumentException>(() => _t.Provision(1, Base32, 5, CodeNow(), "admin"));   // period out of range

        _t.Provision(1, Base32, 300, CodeNow(), "admin");
        Assert.True(_t.IsProvisioned);
        Assert.Equal(300, _t.PeriodSeconds);
        Assert.Contains(_e.Audit.Query(10), a => a.Action == "totp.provisioned");
    }

    [Fact]
    public void The_code_used_to_confirm_cannot_be_reused_to_unlock_something()
    {
        _t.Provision(1, Base32, 300, CodeNow(), "admin");
        Assert.Equal(TotpStatus.Replay, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
        Assert.Equal(TotpStatus.Replay, _t.Verify(CodeNow(), TotpPurpose.Internet).Status);
        _e.Clock.Advance(TimeSpan.FromMinutes(5));   // the next code
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
    }

    [Fact]
    public void The_installer_import_needs_no_confirmation_code_and_stores_the_key_protected()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        Assert.True(_t.IsProvisioned);
        var stored = _e.Settings.Get(SettingKeys.TotpSecret)!;
        Assert.DoesNotContain(Convert.ToBase64String(_secret), stored);        // not the raw key
        Assert.DoesNotContain(Base32, stored);
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);   // and it still verifies
    }

    [Fact]
    public void A_code_works_once_per_purpose_so_one_code_can_open_usb_and_the_internet_but_not_twice()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        var code = CodeNow();
        Assert.Equal(TotpStatus.Ok, _t.Verify(code, TotpPurpose.Usb).Status);
        Assert.Equal(TotpStatus.Replay, _t.Verify(code, TotpPurpose.Usb).Status);
        Assert.Equal(TotpStatus.Ok, _t.Verify(code, TotpPurpose.Internet).Status);
        Assert.Equal(TotpStatus.Replay, _t.Verify(code, TotpPurpose.Internet).Status);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "totp.replay");

        _e.Clock.Advance(TimeSpan.FromMinutes(5));                              // after the rotation a fresh code works again
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
    }

    [Fact]
    public void Winding_the_clock_back_does_not_bring_an_old_code_back()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        var old = CodeNow();
        _e.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
        _e.Clock.Advance(TimeSpan.FromMinutes(-5));                             // someone sets the clock back
        Assert.Equal(TotpStatus.Replay, _t.Verify(old, TotpPurpose.Usb).Status);
    }

    [Fact]
    public void Five_wrong_codes_lock_it_even_for_the_right_code_until_the_lockout_ends()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        var good = CodeNow();
        var wrong = good == "000000" ? "000001" : "000000";
        for (var i = 0; i < 4; i++) Assert.Equal(TotpStatus.Wrong, _t.Verify(wrong, TotpPurpose.Usb).Status);
        Assert.Equal(TotpStatus.Wrong, _t.Verify(wrong, TotpPurpose.Usb).Status);   // the fifth triggers the lock

        var locked = _t.Verify(good, TotpPurpose.Usb);
        Assert.Equal(TotpStatus.Locked, locked.Status);
        Assert.NotNull(locked.LockedUntilUtc);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "totp.locked");

        _e.Clock.Advance(TotpService.LockoutDuration + TimeSpan.FromSeconds(1));
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
    }

    [Fact]
    public void A_correct_code_resets_the_failure_count()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        var wrong = CodeNow() == "000000" ? "000001" : "000000";
        for (var i = 0; i < 4; i++) _t.Verify(wrong, TotpPurpose.Usb);
        Assert.Equal(TotpStatus.Ok, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
        for (var i = 0; i < 4; i++) Assert.Equal(TotpStatus.Wrong, _t.Verify(wrong, TotpPurpose.Internet).Status);
        Assert.Equal(TotpStatus.Replay, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);   // still not locked: the counter had been reset
    }

    [Fact]
    public void Clearing_removes_the_key()
    {
        _t.Provision(null, Base32, 300, null, "installer");
        _t.Clear(1);
        Assert.False(_t.IsProvisioned);
        Assert.Equal(TotpStatus.NotProvisioned, _t.Verify(CodeNow(), TotpPurpose.Usb).Status);
        Assert.Contains(_e.Audit.Query(10), a => a.Action == "totp.cleared");
    }
}
