using System.Text.Json;
using SAMP.Core;
using SAMP.Logging;
using SAMP.Security;
using SAMP.Service;
using Xunit;

namespace SAMP.Tests;

public class LogExportFormatTests
{
    private static readonly TimeZoneInfo Utc = TimeZoneInfo.Utc;
    private static readonly DateTime At = new(2026, 3, 4, 5, 6, 7, DateTimeKind.Utc);

    private static DeviceLogRecord Rec(string type, object payload, long seq = 1) =>
        new(seq, At, type, JsonSerializer.Serialize(payload), "p", "h");

    [Fact]
    public void A_blocked_device_reads_as_a_sentence_not_json()
    {
        var r = Rec("device.connected", new { name = "SanDisk Cruzer", serial = "ABC123", vendorId = "0781", productId = "5567", classCode = "08", massStorage = true,
                                              decision = "Block", reason = "USB is blocked", windowsUser = "CORP\\ravi" });
        var line = LogExportService.FormatDevice(r, _ => null, Utc, false, out _)!;
        Assert.Contains("Device connected", line);
        Assert.Contains("SanDisk Cruzer", line);
        Assert.Contains("serial ABC123", line);
        Assert.Contains("BLOCKED (USB is blocked)", line);
        Assert.Contains("Windows user CORP\\ravi", line);
        Assert.DoesNotContain("{", line);
        Assert.Contains("2026-03-04 05:06:07 +00:00", line);
    }

    [Fact]
    public void The_unblocking_user_is_named()
    {
        var r = Rec("device.connected", new { name = "Stick", decision = "Allow", reason = "x", sampUserId = 5 });
        var line = LogExportService.FormatDevice(r, id => id == 5 ? "priya" : null, Utc, false, out _)!;
        Assert.Contains("ALLOWED", line);
        Assert.Contains("unblocked by priya", line);
    }

    [Fact]
    public void Mirrored_audit_copies_are_left_out_and_heartbeats_only_on_request()
    {
        Assert.Null(LogExportService.FormatDevice(Rec("audit", new { action = "x" }), _ => null, Utc, true, out _));

        var hb = Rec("heartbeat", new { });
        Assert.Null(LogExportService.FormatDevice(hb, _ => null, Utc, false, out var wasHb));
        Assert.True(wasHb);
        Assert.NotNull(LogExportService.FormatDevice(hb, _ => null, Utc, true, out _));
    }

    [Fact]
    public void A_device_name_cannot_forge_a_second_record()
    {
        var r = Rec("device.connected", new { name = "Evil\r\n   99  2026-01-01 00:00:00 +00:00  Device removed  fake\t", decision = "Allow", reason = "r" });
        var line = LogExportService.FormatDevice(r, _ => null, Utc, false, out _)!;
        Assert.DoesNotContain('\n', line);
        Assert.DoesNotContain('\r', line);
        Assert.DoesNotContain('\t', line);

        var audit = new AuditEntry(1, At, null, "a", "line one\nline two", "p", "h");
        Assert.DoesNotContain('\n', LogExportService.FormatAudit(audit, _ => null, Utc));
    }

    [Fact]
    public void Unknown_events_show_their_fields_and_garbage_payloads_do_not_crash()
    {
        Assert.Contains("code: 7", LogExportService.FormatDevice(Rec("something.new", new { code = 7 }), _ => null, Utc, false, out _));
        var bad = new DeviceLogRecord(2, At, "device.connected", "not json {", "p", "h");
        Assert.Contains("not json", LogExportService.FormatDevice(bad, _ => null, Utc, false, out _));
    }

    [Fact]
    public void Times_use_the_configured_zone_with_its_offset()
    {
        var ist = TimeZoneInfo.CreateCustomTimeZone("t", TimeSpan.FromHours(5.5), "t", "t");
        Assert.Equal("2026-03-04 10:36:07 +05:30", LogExportService.Stamp(At, ist));
    }

    [Fact]
    public void Audit_lines_name_the_user_and_fall_back_to_system()
    {
        var named = LogExportService.FormatAudit(new AuditEntry(3, At, 9, "usb.unblock", "30 min", "p", "h"), id => "ravi", Utc);
        Assert.Contains("ravi", named);
        Assert.Contains("usb.unblock", named);
        Assert.Contains("System", LogExportService.FormatAudit(new AuditEntry(4, At, null, "x", null, "p", "h"), _ => null, Utc));
    }
}

public class LogExportApiTests : IDisposable
{
    private readonly ApiEnv _a = new();
    public void Dispose() => _a.Dispose();

    [Fact]
    public void Only_an_admin_with_the_right_password_can_export()
    {
        var admin = _a.AdminToken();
        var op = _a.OperatorToken(admin);

        foreach (var cmd in new[] { "logs.export.start", "logs.export.page", "logs.export.finish", "settings.setRetention" })
            Assert.Equal("unauthorized", _a.Call(cmd, op, new { password = ApiEnv.Pw, section = "audit", days = 10 }).Code);
        Assert.Equal("unauthorized", _a.Call("logs.export.start", null, _a.Pwd).Code);

        Assert.False(_a.Call("logs.export.start", admin, new { password = "wrong-Password-1!" }).Ok);
        Assert.False(_a.Call("logs.export.start", admin).Ok);
    }

    [Fact]
    public void Pages_are_refused_until_the_export_is_started_and_after_it_finishes()
    {
        var admin = _a.AdminToken();
        var early = _a.Call("logs.export.page", admin, new { section = "audit", after = 0 });
        Assert.False(early.Ok);
        Assert.NotEqual("unauthorized", early.Code);   // the app must not sign the Admin out for this

        Assert.True(_a.Call("logs.export.start", admin, _a.Pwd).Ok);
        Assert.True(_a.Call("logs.export.page", admin, new { section = "audit", after = 0 }).Ok);
        Assert.True(_a.Call("logs.export.finish", admin, new { auditRecords = 1, deviceRecords = 0 }).Ok);
        Assert.False(_a.Call("logs.export.page", admin, new { section = "audit", after = 0 }).Ok);
    }

    [Fact]
    public void The_permission_expires_after_fifteen_minutes()
    {
        var admin = _a.AdminToken();
        Assert.True(_a.Call("logs.export.start", admin, _a.Pwd).Ok);
        _a.E.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.False(_a.Call("logs.export.page", admin, new { section = "audit", after = 0 }).Ok);
    }

    [Fact]
    public void A_full_export_is_readable_complete_and_audited_without_the_file_path()
    {
        var admin = _a.AdminToken();
        _a.Log.Append("device.connected", new { name = "Kingston", serial = "S1", decision = "Block", reason = "USB is blocked" });
        _a.Log.Heartbeat();

        var start = _a.Call("logs.export.start", admin, _a.Pwd);
        Assert.True(start.Ok, start.Error);
        var header = start.Data!.Value.GetProperty("header").GetString()!;
        Assert.Contains("integrity VERIFIED", header);
        Assert.Contains("decrypted", header);

        string Read(string section)
        {
            var all = new System.Text.StringBuilder();
            long after = 0;
            while (true)
            {
                var p = _a.Call("logs.export.page", admin, new { section, after });
                Assert.True(p.Ok, p.Error);
                all.Append(p.Data!.Value.GetProperty("text").GetString());
                if (p.Data.Value.GetProperty("done").GetBoolean()) break;
                after = p.Data.Value.GetProperty("next").GetInt64();
            }
            return all.ToString();
        }

        var audit = Read("audit");
        Assert.Contains("AUDIT LOG", audit);
        Assert.Contains("admin", audit);
        var device = Read("device");
        Assert.Contains("Kingston", device);
        Assert.Contains("BLOCKED", device);
        Assert.DoesNotContain("Heartbeat", device);

        Assert.True(_a.Call("logs.export.finish", admin, new { auditRecords = 5, deviceRecords = 1 }).Ok);
        var trail = _a.E.Audit.Query(50).Select(e => $"{e.Action} {e.Details}").ToList();
        Assert.Contains(trail, t => t.StartsWith("logs.export_started"));
        Assert.Contains(trail, t => t.StartsWith("logs.exported"));
        Assert.DoesNotContain(trail, t => t.Contains(":\\") || t.Contains(".txt"));
    }

    [Fact]
    public void Paging_covers_every_record_exactly_once()
    {
        var admin = _a.AdminToken();
        for (var i = 0; i < 1300; i++) _a.Log.Append("device.connected", new { name = $"Dev{i:D4}", decision = "Allow", reason = "r" });
        Assert.True(_a.Call("logs.export.start", admin, _a.Pwd).Ok);

        var seen = new List<string>();
        long after = 0;
        var pages = 0;
        while (true)
        {
            var p = _a.Call("logs.export.page", admin, new { section = "device", after });
            Assert.True(p.Ok, p.Error);
            var text = p.Data!.Value.GetProperty("text").GetString()!;
            Assert.True(text.Length < 200_000);
            seen.AddRange(System.Text.RegularExpressions.Regex.Matches(text, @"Dev\d{4}").Select(m => m.Value));
            pages++;
            if (p.Data.Value.GetProperty("done").GetBoolean()) break;
            after = p.Data.Value.GetProperty("next").GetInt64();
        }
        Assert.True(pages >= 3);
        Assert.Equal(1300, seen.Count);
        Assert.Equal(1300, seen.Distinct().Count());
    }

    [Fact]
    public void Retention_is_validated_saved_applied_and_audited()
    {
        var admin = _a.AdminToken();
        Assert.False(_a.Call("settings.setRetention", admin, new { days = 3 }).Ok);
        Assert.False(_a.Call("settings.setRetention", admin, new { days = 99999 }).Ok);

        Assert.True(_a.Call("settings.setRetention", admin, new { days = 90 }).Ok);
        Assert.Equal(90, _a.Log.RetentionDays);
        Assert.Equal(90, _a.Call("settings.get", admin).Data!.Value.GetProperty("retentionDays").GetInt32());
        Assert.Equal("90", _a.E.Settings.Get(SettingKeys.LogRetentionDays));
        Assert.Contains(_a.E.Audit.Query(20), e => e.Action == "settings.log_retention" && e.Details!.Contains("90"));
    }
}

public class LogRetentionTests
{
    [Theory]
    [InlineData(null, 30)]
    [InlineData("", 30)]
    [InlineData("abc", 30)]
    [InlineData("6", 30)]
    [InlineData("7", 7)]
    [InlineData("365", 365)]
    [InlineData("3650", 3650)]
    [InlineData("3651", 30)]
    public void Saved_value_is_used_only_when_valid(string? saved, int expected) =>
        Assert.Equal(expected, LogRetention.FromSetting(saved));
}

public class AdminProvisioningTests : IDisposable
{
    private readonly ApiEnv _a = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "samp-adm-" + Guid.NewGuid().ToString("N"));
    public void Dispose() { _a.Dispose(); try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private const string AdminPw = "Initial-Secret-7731!";
    private const string UninstallPw = "Default-Uninstall-88!";

    private void Drop(object payload)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, AdminProvisioning.FileName), Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload))));
    }

    private bool Import() => AdminProvisioning.ImportPending(_a.E.UserService, _a.E.Users, _a.E.Uninstall, _a.E.Audit, _dir);

    [Fact]
    public void Nothing_to_do_without_a_file()
    {
        Assert.False(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
    }

    [Fact]
    public void Defaults_create_the_admin_and_uninstall_password_and_the_file_is_wiped()
    {
        Drop(new { adminUsername = "admin", adminDisplayName = "Administrator", adminPassword = AdminPw, uninstallPassword = UninstallPw, requireAdminPasswordChange = false });
        Assert.True(Import());

        Assert.False(File.Exists(Path.Combine(_dir, AdminProvisioning.FileName)));
        Assert.False(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        var login = _a.Call("login", args: new { username = "admin", password = AdminPw });
        Assert.True(login.Ok, login.Error);
        Assert.False(login.Data!.Value.GetProperty("user").GetProperty("mustChangePassword").GetBoolean());
        Assert.True(_a.E.Uninstall.Verify(UninstallPw).Status == UninstallVerifyStatus.Ok);
        Assert.DoesNotContain(_a.E.Audit.Query(50), e => (e.Details ?? "").Contains(AdminPw) || (e.Details ?? "").Contains(UninstallPw));
    }

    [Fact]
    public void The_admin_must_change_the_password_unless_the_file_says_otherwise()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw });
        Import();
        var login = _a.Call("login", args: new { username = "admin", password = AdminPw });
        Assert.True(login.Data!.Value.GetProperty("user").GetProperty("mustChangePassword").GetBoolean());
    }

    [Fact]
    public void A_weak_uninstall_password_creates_nothing_and_leaves_the_setup_screen()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = "weak" });
        Assert.True(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        Assert.Contains(_a.E.Audit.Query(10), e => e.Action == "provision.failed");
        Assert.False(File.Exists(Path.Combine(_dir, AdminProvisioning.FileName)));
    }

    private const string ItPw = "It-Admin-Secret-4421!";

    [Fact]
    public void An_IT_admin_is_created_next_to_the_first_admin_with_the_admin_role()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw, requireAdminPasswordChange = false,
                   itAdminUsername = "it_admin", itAdminDisplayName = "IT Administrator", itAdminPassword = ItPw });
        Assert.True(Import());

        var admin = _a.Call("login", args: new { username = "admin", password = AdminPw });
        Assert.True(admin.Ok, admin.Error);
        var it = _a.Call("login", args: new { username = "it_admin", password = ItPw });
        Assert.True(it.Ok, it.Error);
        var user = it.Data!.Value.GetProperty("user");
        Assert.Equal("Admin", user.GetProperty("role").GetString());
        Assert.Equal("IT Administrator", user.GetProperty("displayName").GetString());
        Assert.False(user.GetProperty("mustChangePassword").GetBoolean());
        Assert.Contains(_a.E.Audit.Query(50), e => e.Action == "provision.completed" && (e.Details ?? "").Contains("it_admin"));
        Assert.DoesNotContain(_a.E.Audit.Query(50), e => (e.Details ?? "").Contains(ItPw) || (e.Details ?? "").Contains(AdminPw));
        Assert.False(File.Exists(Path.Combine(_dir, AdminProvisioning.FileName)));
    }

    [Fact]
    public void Both_admins_must_change_their_password_at_first_sign_in_unless_the_file_says_otherwise()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw, itAdminUsername = "it_admin", itAdminPassword = ItPw });
        Import();
        Assert.True(_a.Call("login", args: new { username = "admin", password = AdminPw }).Data!.Value.GetProperty("user").GetProperty("mustChangePassword").GetBoolean());
        Assert.True(_a.Call("login", args: new { username = "it_admin", password = ItPw }).Data!.Value.GetProperty("user").GetProperty("mustChangePassword").GetBoolean());
    }

    [Fact]
    public void A_weak_IT_admin_password_creates_nothing_not_even_the_first_admin()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw, itAdminUsername = "it_admin", itAdminPassword = "weak" });
        Assert.True(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        Assert.Null(_a.E.Users.GetByUsername("admin"));
        Assert.Contains(_a.E.Audit.Query(10), e => e.Action == "provision.failed");
    }

    [Fact]
    public void The_IT_admin_needs_a_password_and_a_different_name_from_the_first_admin()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw, itAdminUsername = "it_admin" });   // no password
        Assert.True(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());

        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw, itAdminUsername = "ADMIN", itAdminPassword = ItPw });   // same name
        Assert.True(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());
        Assert.Null(_a.E.Users.GetByUsername("it_admin"));
    }

    [Fact]
    public void Without_IT_fields_only_the_first_admin_is_created_as_before()
    {
        Drop(new { adminUsername = "admin", adminPassword = AdminPw, uninstallPassword = UninstallPw });
        Import();
        Assert.Single(_a.E.Users.List());
    }

    [Fact]
    public void An_upgrade_adds_a_missing_IT_admin_without_touching_existing_accounts()
    {
        _a.Setup();
        var before = _a.E.Users.List().Count;
        Drop(new { adminUsername = "other", adminPassword = AdminPw, uninstallPassword = UninstallPw, requireAdminPasswordChange = false,
                   itAdminUsername = "it_admin", itAdminDisplayName = "IT Administrator", itAdminPassword = ItPw });
        Assert.True(Import());

        Assert.Equal(before + 1, _a.E.Users.List().Count);
        Assert.Null(_a.E.Users.GetByUsername("other"));
        var it = _a.Call("login", args: new { username = "it_admin", password = ItPw });
        Assert.True(it.Ok, it.Error);
        Assert.Equal("Admin", it.Data!.Value.GetProperty("user").GetProperty("role").GetString());
        Assert.Contains(_a.E.Audit.Query(20), e => e.Action == "provision.it_admin_added");
        Assert.False(File.Exists(Path.Combine(_dir, AdminProvisioning.FileName)));

        // a second upgrade finds it and changes nothing
        Drop(new { adminUsername = "other", adminPassword = AdminPw, uninstallPassword = UninstallPw, itAdminUsername = "it_admin", itAdminPassword = "Another-Secret-9981!" });
        Assert.True(Import());
        Assert.Equal(before + 1, _a.E.Users.List().Count);
        Assert.True(_a.Call("login", args: new { username = "it_admin", password = ItPw }).Ok);
    }

    [Fact]
    public void Garbage_files_are_consumed_without_crashing_and_an_existing_setup_is_never_overwritten()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, AdminProvisioning.FileName), "%%% not base64 %%%");
        Assert.True(Import());
        Assert.True(_a.Call("setup.status").Data!.Value.GetProperty("needsSetup").GetBoolean());

        _a.Setup();
        Drop(new { adminUsername = "other", adminPassword = AdminPw, uninstallPassword = UninstallPw });
        Assert.True(Import());
        Assert.Null(_a.E.Users.GetByUsername("other"));
        Assert.Contains(_a.E.Audit.Query(20), e => e.Action == "provision.skipped");
    }
}
