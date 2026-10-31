using System.Security.Cryptography;
using System.Text;

namespace SAMP.Security;

/// <summary>
/// RFC 6238 time-based one-time passwords (HMAC-SHA1, 6 digits). The period is configurable: the default is 5 minutes so the
/// IT Admin can read a code out and it is still good when the operator types it, while authenticator apps that only support
/// 30 seconds can be used by choosing 30.
/// </summary>
public static class Totp
{
    public const int Digits = 6;
    public const int DefaultPeriodSeconds = 300;
    public const int MinPeriodSeconds = 30;
    public const int MaxPeriodSeconds = 3600;
    /// <summary>A code is also accepted this long before its period starts and after it ends (clock differences between the phone and the PC).</summary>
    public static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(30);
    public const int MinSecretBytes = 10;

    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(20);   // 160 bits, the size RFC 4226 recommends

    public static long StepAt(DateTime utc, int periodSeconds) =>
        (long)Math.Floor((utc.ToUniversalTime() - DateTime.UnixEpoch).TotalSeconds / periodSeconds);

    /// <summary>The code for a time step.</summary>
    public static string Code(byte[] secret, long step, int digits = Digits)
    {
        Span<byte> counter = stackalloc byte[8];
        for (var i = 7; i >= 0; i--) { counter[i] = (byte)(step & 0xFF); step >>= 8; }
        using var hmac = new HMACSHA1(secret);
        var hash = hmac.ComputeHash(counter.ToArray());
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        var mod = 1;
        for (var i = 0; i < digits; i++) mod *= 10;
        return (binary % mod).ToString().PadLeft(digits, '0');
    }

    /// <summary>
    /// The step whose code equals <paramref name="code"/> at this moment, or null. A code is valid for its whole period, plus
    /// <see cref="ClockTolerance"/> either side: the previous step only just after it ended, the next one only just before it starts.
    /// </summary>
    public static long? Match(byte[] secret, string? code, DateTime nowUtc, int periodSeconds)
    {
        if (string.IsNullOrEmpty(code) || code.Length != Digits || !code.All(char.IsAsciiDigit)) return null;
        var now = nowUtc.ToUniversalTime();
        var step = StepAt(now, periodSeconds);
        var intoStep = (now - DateTime.UnixEpoch).TotalSeconds - step * (double)periodSeconds;   // seconds since this step began
        var candidates = new List<long> { step };
        if (intoStep <= ClockTolerance.TotalSeconds) candidates.Add(step - 1);
        if (periodSeconds - intoStep <= ClockTolerance.TotalSeconds) candidates.Add(step + 1);

        long? hit = null;
        foreach (var s in candidates)
        {
            // compare every candidate in constant time, so the response time does not reveal which one was close
            var expected = Encoding.ASCII.GetBytes(Code(secret, s));
            if (CryptographicOperations.FixedTimeEquals(expected, Encoding.ASCII.GetBytes(code)) && hit is null) hit = s;
        }
        return hit;
    }

    // ---- Base32 (RFC 4648), the form authenticator apps use for the shared key ------------------------------

    public static string ToBase32(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5) { sb.Append(Base32Alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    /// <summary>Reads a Base32 key; spaces, dashes, lower case and "=" padding are ignored. Null when it is not valid Base32.</summary>
    public static byte[]? FromBase32(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var clean = new string(text.Where(c => c is not (' ' or '-' or '=' or '\t' or '\r' or '\n')).ToArray()).ToUpperInvariant();
        if (clean.Length == 0) return null;
        var bytes = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var c in clean)
        {
            var v = Base32Alphabet.IndexOf(c);
            if (v < 0) return null;
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) { bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF)); bits -= 8; }
        }
        return bytes.ToArray();
    }

    /// <summary>The key grouped in fours for reading aloud or typing: ABCD-EFGH-…</summary>
    public static string Grouped(string base32) =>
        string.Join('-', Enumerable.Range(0, (base32.Length + 3) / 4).Select(i => base32.Substring(i * 4, Math.Min(4, base32.Length - i * 4))));

    /// <summary>The link a QR code carries; authenticator apps read the key, the period and the digits from it.</summary>
    public static string OtpAuthUri(string issuer, string account, string base32, int periodSeconds) =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}" +
        $"?secret={base32}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={periodSeconds}";
}
