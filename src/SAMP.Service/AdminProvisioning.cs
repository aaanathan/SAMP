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

    /// <param name="ItAdminUsername">Optional second Admin for IT (all three IT fields are set together, or none).</param>
    public sealed record Credentials(string AdminUsername, string AdminDisplayName, string AdminPassword, string UninstallPassword, bool RequireAdminPasswordChange,
        string? ItAdminUsername = null, string ItAdminDisplayName = "", string? ItAdminPassword = null);

    /// <returns>True when a file was found (and consumed, whether or not it was usable).</returns>
    public static bool ImportPending(UserService users, IUserStore userStore, UninstallPasswordService uninstall, IAuditLog audit, string? directory = null)
    {
        var dir = directory ?? TotpProvisioning.DefaultDirectory;
        var path = Path.Combine(dir, FileName);
        if (!File.Exists(path)) return false;
        try
        {
            var existing = userStore.List();
            if (existing.Count > 0)
            {
                // An upgrade over an existing install: never touch existing accounts or passwords, but add the IT Admin if it is missing.
                AddMissingItAdmin(existing, users, userStore, audit, path);
                return true;
            }
            var c = Parse(File.ReadAllText(path));
            // Check every secret first so a bad one cannot leave a half-finished setup.
            uninstall.EnsureAcceptable(c.UninstallPassword);
            users.EnsurePasswordAcceptable(c.AdminUsername, c.AdminPassword);
            if (c.ItAdminUsername != null)
            {
                if (string.Equals(c.ItAdminUsername.Trim(), c.AdminUsername.Trim(), StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("The IT Admin must have a different user name from the first Admin.");
                users.EnsurePasswordAcceptable(c.ItAdminUsername, c.ItAdminPassword!);
            }

            var admin = users.CreateInitialAdmin(c.AdminUsername, c.AdminDisplayName, c.AdminPassword, mustChange: c.RequireAdminPasswordChange);
            uninstall.SetInitial(admin.Id, c.UninstallPassword);
            var itNote = "";
            if (c.ItAdminUsername != null)
            {
                var it = users.CreateUser(admin.Id, c.ItAdminUsername, c.ItAdminDisplayName, c.ItAdminPassword!, Role.Admin, c.RequireAdminPasswordChange);
                itNote = $" and the IT Admin '{it.Username}'";
            }
            audit.Append(admin.Id, "provision.completed",
                $"First Admin '{admin.Username}'{itNote} and the uninstall password were created from the installer's defaults" +
                (c.RequireAdminPasswordChange ? "; each Admin must change the password at first sign-in." : "."));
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

    private static void AddMissingItAdmin(IReadOnlyList<User> existing, UserService users, IUserStore userStore, IAuditLog audit, string path)
    {
        const string skipped = "Default credentials were ignored because setup was already completed.";
        Credentials c;
        try { c = Parse(File.ReadAllText(path)); }
        catch (Exception e) when (e is ArgumentException or JsonException or FormatException or IOException)
        {
            audit.Append(null, "provision.skipped", skipped);
            return;
        }
        var owner = existing.FirstOrDefault(u => u.Role == Role.Admin && u.IsActive);
        if (c.ItAdminUsername == null || owner == null || userStore.GetByUsername(c.ItAdminUsername.Trim()) != null)
        {
            audit.Append(null, "provision.skipped", skipped);
            return;
        }
        try
        {
            var it = users.CreateUser(owner.Id, c.ItAdminUsername, c.ItAdminDisplayName, c.ItAdminPassword!, Role.Admin, c.RequireAdminPasswordChange);
            audit.Append(owner.Id, "provision.it_admin_added",
                $"The IT Admin '{it.Username}' was added from the installer's defaults during an upgrade; existing accounts were not changed" +
                (c.RequireAdminPasswordChange ? "; the IT Admin must change the password at first sign-in." : "."));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or PasswordPolicyException)
        {
            audit.Append(null, "provision.failed", $"The IT Admin could not be added during the upgrade ({e.Message}).");
        }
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
        string? Opt(string n) => r.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString()) ? e.GetString() : null;
        var itUser = Opt("itAdminUsername");
        var itPassword = Opt("itAdminPassword");
        if ((itUser == null) != (itPassword == null)) throw new ArgumentException("'itAdminUsername' and 'itAdminPassword' must be given together.");
        return new Credentials(Req("adminUsername"), display, Req("adminPassword"), Req("uninstallPassword"), change,
            itUser, Opt("itAdminDisplayName") ?? "", itPassword);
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
