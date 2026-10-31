using QRCoder;
using SAMP.Security;

// Creates the ONE shared IT-unlock secret used on every SAMP machine, and the QR code the IT Admin scans into an authenticator app.
//
//   dotnet run --project tools/TotpQr                      create it (does nothing if it already exists)
//   dotnet run --project tools/TotpQr -- --force           make a NEW secret (every installed machine must then be given it again)
//   dotnet run --project tools/TotpQr -- --period 30       30-second codes (for Google / Microsoft Authenticator); default is 300 (5 minutes)
//
// Output goes to <repository root>/TOTP_QR/ (git-ignored: it holds the secret):
//   totp-secret.txt          the key (line 1) and the code period (line 2); the installer build picks this up
//   SAMP-IT-Unlock-QR.png    the QR code to scan
//   README.txt               how to use them
return Run(args);

static int Run(string[] args)
{
    var force = args.Contains("--force");
    var period = int.TryParse(ValueOf(args, "--period"), out var p) ? p : Totp.DefaultPeriodSeconds;
    if (period is < Totp.MinPeriodSeconds or > Totp.MaxPeriodSeconds)
    {
        Console.Error.WriteLine($"--period must be between {Totp.MinPeriodSeconds} and {Totp.MaxPeriodSeconds} seconds.");
        return 2;
    }

    var outDir = ValueOf(args, "--out") ?? Path.Combine(FindRepoRoot(), "TOTP_QR");
    Directory.CreateDirectory(outDir);
    var secretFile = Path.Combine(outDir, "totp-secret.txt");
    var qrFile = Path.Combine(outDir, "SAMP-IT-Unlock-QR.png");

    if (File.Exists(secretFile) && !force)
    {
        Console.WriteLine($"A secret already exists in {outDir}. Nothing changed (use --force to replace it).");
        return 0;
    }

    var secret = Totp.ToBase32(Totp.NewSecret());
    const string issuer = "SAMP", account = "IT Unlock";
    var uri = Totp.OtpAuthUri(issuer, account, secret, period);

    File.WriteAllText(secretFile, secret + Environment.NewLine + period + Environment.NewLine);
    using (var generator = new QRCodeGenerator())
    using (var data = generator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.Q))
        File.WriteAllBytes(qrFile, new PngByteQRCode(data).GetGraphic(20));

    File.WriteAllText(Path.Combine(outDir, "README.txt"), Readme(secret, period));
    Console.WriteLine($"Created in {outDir}:");
    Console.WriteLine("  totp-secret.txt        (the key; keep it secret)");
    Console.WriteLine("  SAMP-IT-Unlock-QR.png  (scan this in an authenticator app)");
    Console.WriteLine("  README.txt");
    return 0;
}

static string Readme(string secret, int period)
{
    var minutes = period % 60 == 0 ? $"{period / 60} minute(s)" : $"{period} seconds";
    return $"""
        SAMP - IT unlock code
        =====================

        This folder holds the ONE shared secret every SAMP machine uses for the IT unlock code. Treat it like a password.
        It is git-ignored and must never be committed, e-mailed or left on a shared drive.

        1. Scan SAMP-IT-Unlock-QR.png with an authenticator app. The entry is called "SAMP - IT Unlock".
           Typing it in instead: account "SAMP IT Unlock", key {Totp.Grouped(secret)}, time-based, 6 digits, {period} seconds.
        2. The app now shows a 6-digit code that changes every {minutes}. An Operator who needs to unblock USB storage or the
           internet types their own password and the code you read out to them. Each code works once per purpose
           (once for USB, once for the internet) and is valid until the next change plus about 30 seconds of clock tolerance.
        3. Build the installer: installer\build.ps1 reads totp-secret.txt from this folder and bakes the secret into the installer.
           Every machine installed from it gets the secret on first start. Anyone who can read the installer file can extract
           the secret, so keep the installer files as protected as this folder.
        4. Already-installed machine: Policy page > IT unlock code (Admin) - enter your password, the key above, and the code your app shows.

        Authenticator apps: the {minutes} period needs an app that supports custom periods (Aegis, Bitwarden, 1Password,
        2FAS, Ente Auth, FreeOTP). Google Authenticator and Microsoft Authenticator always use 30 seconds and will show
        codes that do NOT match. For those, regenerate with:  dotnet run --project tools/TotpQr -- --force --period 30

        To replace the secret (lost phone, leaked file): run the tool with --force, rescan the new QR, rebuild the installer and
        reinstall or re-enter the key on every machine. Old codes stop working on a machine as soon as it has the new key.
        """;
}

static string? ValueOf(string[] args, string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}

static string FindRepoRoot()
{
    foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        for (var dir = new DirectoryInfo(start); dir != null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "SAMP.slnx"))) return dir.FullName;
    throw new InvalidOperationException("Run this from inside the SAMP repository, or pass --out <folder>.");
}
