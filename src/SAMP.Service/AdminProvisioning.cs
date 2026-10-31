using System.Text;
using System.Text.Json;
using SAMP.Core;
using SAMP.Security;

namespace SAMP.Service;

/// <summary>
/// Creates the first Admin and the uninstall password from the default credentials the installer leaves in a folder only SYSTEM and
/// Administrators can read (the same hand-over as the IT-unlock secret), then wipes the file. Nothing is created when setup has already
/// been done; when the file is unusable (weak password, bad JSON) nothing is created either and the app's normal setup screen is used.
/// The file holds base64 of a small JSON document. Passwords are never logged or audited.
/// </summary>
public static class AdminProvisioning
{
    public const string FileName = "admin-provision.txt";

    public sealed record Credentials(string AdminUsername, string AdminDisplayName, string AdminPassword, string UninstallPassword, bool RequireAdminPasswordChange);

    /// <returns>True when a file was found (and consumed, whether or not it was usable).</returns>
    public static bool ImportPending(UserService users, IUserStore userStore, UninstallPasswordService uninstall, IAuditLog audit, string? directory = null)
    {
        var dir = directory ?? TotpProvisioning.DefaultDirectory;
        var path = Path.Combine(dir, FileName);
        if (!File.Exists(path)) return false;
        try
        {
            if (userStore.List().Count > 0)
            {
                audit.Append(null, "provision.skipped", "Default credentials were ignored because setup was already completed.");
                return true;
            }
            var c = Parse(File.ReadAllText(path));
            uninstall.EnsureAcceptable(c.UninstallPassword);   // check both secrets first so a bad one cannot leave a half-finished setup
            var admin = users.CreateInitialAdmin(c.AdminUsername, c.AdminDisplayName, c.AdminPassword, mustChange: c.RequireAdminPasswordChange);
            uninstall.SetInitial(admin.Id, c.UninstallPassword);
            audit.Append(admin.Id, "provision.completed",
                $"First Admin '{admin.Username}' and the uninstall password were created from the installer's defaults" +
                (c.RequireAdminPasswordChange ? "; the Admin must change the password at first sign-in." : "."));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or PasswordPolicyException or JsonException or FormatException or IOException or UnauthorizedAccessException)
        {
            // e.Message never contains a password: it comes from our own validation text or the parser
            audit.Append(null, "provision.failed", $"Default credentials were not applied ({e.Message}). The setup screen will ask for them instead.");
        }
        finally
        {
            Wipe(path);
            try { if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return true;
    }

    public static Credentials Parse(string fileText)
    {
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(fileText.Trim()));
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        string Req(string n) => r.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString())
            ? e.GetString()!
            : throw new ArgumentException($"'{n}' is missing.");
        var change = !r.TryGetProperty("requireAdminPasswordChange", out var c) || c.ValueKind != JsonValueKind.False;   // safer default: true
        var display = r.TryGetProperty("adminDisplayName", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString()! : "";
        return new Credentials(Req("adminUsername"), display, Req("adminPassword"), Req("uninstallPassword"), change);
    }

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
