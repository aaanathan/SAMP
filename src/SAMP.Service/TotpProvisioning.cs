using SAMP.Core;
using SAMP.Security;

namespace SAMP.Service;

/// <summary>
/// Picks up the shared IT-unlock secret the installer leaves in a folder only SYSTEM and Administrators can read, stores it
/// (machine-protected) and wipes the file. Line 1 is the Base32 key; an optional line 2 is the code period in seconds.
/// </summary>
public static class TotpProvisioning
{
    public const string FileName = "totp-secret.txt";

    public static string DefaultDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SAMP.Provision");

    /// <returns>True when a file was found (and consumed, whether or not it was valid).</returns>
    public static bool ImportPending(TotpService totp, IAuditLog audit, string? directory = null)
    {
        var dir = directory ?? DefaultDirectory;
        var path = Path.Combine(dir, FileName);
        if (!File.Exists(path)) return false;
        try
        {
            var lines = File.ReadAllLines(path).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToArray();
            var secret = lines.FirstOrDefault() ?? "";
            var period = lines.Length > 1 && int.TryParse(lines[1], out var p) ? p : Totp.DefaultPeriodSeconds;
            totp.Provision(null, secret, period, confirmCode: null, source: "installer");
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException)
        {
            audit.Append(null, "totp.import_failed", e.Message);
        }
        finally
        {
            Wipe(path);
            try { if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return true;
    }

    /// <summary>Overwrites the secret before deleting, so it does not linger in the file's old blocks.</summary>
    private static void Wipe(string path)
    {
        try
        {
            var length = new FileInfo(path).Length;
            File.WriteAllBytes(path, new byte[Math.Max(length, 64)]);
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best effort */ }
    }
}
