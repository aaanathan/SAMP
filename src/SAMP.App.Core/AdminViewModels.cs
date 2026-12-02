using System.Collections.ObjectModel;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SAMP.Client;
using SAMP.Core;

namespace SAMP.App.Core;

/// <summary>Master-detail: pick a user on the left to edit them, or press "New user" to add one.</summary>
public sealed partial class UsersViewModel(ISampService svc) : ViewModelBase
{
    public static IReadOnlyList<string> Roles { get; } = new[] { "Admin", "Operator", "Viewer" };
    public const string PasswordHint = "At least 12 characters, using at least 3 of: lowercase, uppercase, digit, symbol.";

    [ObservableProperty] private UserInfo? _selectedUser;
    [ObservableProperty] private bool _isNewUser;

    [ObservableProperty] private string _newUsername = "";
    [ObservableProperty] private string _newDisplayName = "";
    [ObservableProperty] private string _newPassword = "";
    [ObservableProperty] private string _confirmNewPassword = "";
    [ObservableProperty] private string _newRole = "Operator";

    [ObservableProperty] private string _editRole = "Operator";
    [ObservableProperty] private string _resetPassword = "";
    [ObservableProperty] private string _confirmResetPassword = "";

    private bool _keepMessages;

    public ObservableCollection<UserInfo> Users { get; } = new();

    public bool ShowNew => IsNewUser;
    public bool ShowEdit => SelectedUser != null && !IsNewUser;
    public bool ShowHint => !ShowNew && !ShowEdit;
    public string ToggleActiveText => SelectedUser?.IsActive == true ? "Disable account" : "Enable account";
    public string StatusText => SelectedUser is null ? "" : SelectedUser.IsActive ? "Active" : "Disabled";
    public string NewRoleHelp => RoleHelp(NewRole);
    public string EditRoleHelp => RoleHelp(EditRole);
    public string NewPasswordMismatch => ConfirmNewPassword.Length > 0 && NewPassword != ConfirmNewPassword ? "The passwords do not match." : "";
    public string ResetPasswordMismatch => ConfirmResetPassword.Length > 0 && ResetPassword != ConfirmResetPassword ? "The passwords do not match." : "";

    private static string RoleHelp(string role) => role switch
    {
        "Admin" => "Full control: users, device rules, settings and logs, plus USB access.",
        "Operator" => "Can unblock and block USB storage. Cannot manage users or settings.",
        _ => "Can sign in and see the USB status only.",
    };

    partial void OnSelectedUserChanged(UserInfo? value)
    {
        if (value != null)
        {
            IsNewUser = false;
            EditRole = value.Role;
            ResetPassword = ConfirmResetPassword = "";
        }
        if (!_keepMessages) Clear();
        OnPropertyChanged(nameof(ShowEdit));
        OnPropertyChanged(nameof(ShowHint));
        OnPropertyChanged(nameof(ToggleActiveText));
        OnPropertyChanged(nameof(StatusText));
    }

    partial void OnIsNewUserChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowNew));
        OnPropertyChanged(nameof(ShowEdit));
        OnPropertyChanged(nameof(ShowHint));
    }

    partial void OnNewRoleChanged(string value) => OnPropertyChanged(nameof(NewRoleHelp));
    partial void OnEditRoleChanged(string value) => OnPropertyChanged(nameof(EditRoleHelp));
    partial void OnNewPasswordChanged(string value) => OnPropertyChanged(nameof(NewPasswordMismatch));
    partial void OnConfirmNewPasswordChanged(string value) => OnPropertyChanged(nameof(NewPasswordMismatch));
    partial void OnResetPasswordChanged(string value) => OnPropertyChanged(nameof(ResetPasswordMismatch));
    partial void OnConfirmResetPasswordChanged(string value) => OnPropertyChanged(nameof(ResetPasswordMismatch));

    public override async Task LoadAsync()
    {
        await RunAsync(svc.ListUsersAsync, list =>
        {
            var selectedId = SelectedUser?.Id;
            Users.Clear();
            foreach (var u in list) Users.Add(u);
            SelectedUser = Users.FirstOrDefault(u => u.Id == selectedId);
        });
    }

    [RelayCommand]
    private void StartNewUser()
    {
        SelectedUser = null;
        NewUsername = NewDisplayName = NewPassword = ConfirmNewPassword = "";
        NewRole = "Operator";
        Clear();
        IsNewUser = true;
    }

    [RelayCommand]
    private void CancelNewUser()
    {
        NewUsername = NewDisplayName = NewPassword = ConfirmNewPassword = "";
        Clear();
        IsNewUser = false;
    }

    [RelayCommand]
    private async Task CreateAsync()
    {
        Clear();
        if (string.IsNullOrWhiteSpace(NewUsername)) { ErrorMessage = "Enter a username."; return; }
        if (string.IsNullOrEmpty(NewPassword)) { ErrorMessage = "Enter a temporary password."; return; }
        if (NewPassword != ConfirmNewPassword) { ErrorMessage = "The password and its confirmation do not match."; return; }

        UserInfo? created = null;
        var ok = await RunAsync(() => svc.CreateUserAsync(NewUsername.Trim(), NewDisplayName, NewPassword, NewRole, true), u => created = u,
            "User created. They must change the password at first sign-in.");
        NewPassword = ConfirmNewPassword = "";
        if (!ok) return;
        NewUsername = NewDisplayName = "";
        _keepMessages = true;
        try
        {
            await ReloadAsync();
            // Show the new account right away so a role or password can still be adjusted.
            SelectedUser = Users.FirstOrDefault(u => u.Id == created?.Id);
            IsNewUser = false;
        }
        finally { _keepMessages = false; }
    }

    [RelayCommand]
    private async Task ToggleActiveAsync()
    {
        if (SelectedUser == null) return;
        var enable = !SelectedUser.IsActive;
        if (await RunAsync(() => svc.SetUserActiveAsync(SelectedUser.Id, enable), _ => { },
                enable ? "Account enabled." : "Account disabled. Their sessions were ended."))
            await ReloadKeepingMessageAsync();
    }

    [RelayCommand]
    private async Task SaveRoleAsync()
    {
        if (SelectedUser == null) return;
        if (EditRole == SelectedUser.Role) { InfoMessage = "The role is unchanged."; return; }
        if (await RunAsync(() => svc.SetUserRoleAsync(SelectedUser.Id, EditRole), _ => { }, $"Role changed to {EditRole}."))
            await ReloadKeepingMessageAsync();
    }

    [RelayCommand]
    private async Task ResetPasswordAsync()
    {
        Clear();
        if (SelectedUser == null) { ErrorMessage = "Select a user first."; return; }
        if (string.IsNullOrEmpty(ResetPassword)) { ErrorMessage = "Enter a temporary password."; return; }
        if (ResetPassword != ConfirmResetPassword) { ErrorMessage = "The password and its confirmation do not match."; return; }
        await RunAsync(() => svc.ResetUserPasswordAsync(SelectedUser.Id, ResetPassword), _ => { },
            "Password reset. The user must change it at next sign-in.");
        ResetPassword = ConfirmResetPassword = "";
    }

    private async Task ReloadKeepingMessageAsync()
    {
        _keepMessages = true;
        try { await ReloadAsync(); }
        finally { _keepMessages = false; }
    }
}

/// <summary>A value with a label people can read (the value is what the service stores).</summary>
public sealed record Choice(string Value, string Label);

/// <summary>Device rules: a list on the left, a guided form on the right for adding or changing one.</summary>
public sealed partial class RulesViewModel(ISampService svc) : ViewModelBase
{
    public static IReadOnlyList<string> Actions { get; } = new[] { "Block", "Allow" };
    public static IReadOnlyList<string> MatchTypes { get; } = new[] { "DeviceClass", "VendorId", "VendorProduct", "Serial" };
    public static IReadOnlyList<string> Scopes { get; } = new[] { "Always", "OnlyWhenLocked" };

    public static IReadOnlyList<Choice> MatchOptions { get; } = new[]
    {
        new Choice("DeviceClass", "Device class (e.g. all storage devices)"),
        new Choice("VendorId", "Vendor (all products of a manufacturer)"),
        new Choice("VendorProduct", "Vendor + product (one model)"),
        new Choice("Serial", "One specific device (serial number)"),
    };

    public static IReadOnlyList<Choice> ClassPicks { get; } = new[]
    {
        new Choice("08", "Mass storage"), new Choice("03", "Keyboard / mouse"), new Choice("07", "Printer"),
        new Choice("09", "Hub"), new Choice("E0", "Wireless"), new Choice("01", "Audio"),
    };

    [ObservableProperty] private RuleInfo? _selectedRule;
    [ObservableProperty] private long _editId;
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private bool _enabled = true;
    [ObservableProperty] private string _action = "Block";
    [ObservableProperty] private string _matchType = "VendorProduct";
    [ObservableProperty] private string _value = "";
    [ObservableProperty] private string _scope = "Always";
    [ObservableProperty] private string? _note;
    [ObservableProperty] private bool _confirmingDelete;
    [ObservableProperty] private bool _dontLog;

    public ObservableCollection<RuleInfo> Rules { get; } = new();

    // ---- what the form shows -------------------------------------------------------------------------
    public bool IsEditing => EditId != 0;
    public string FormTitle => IsEditing ? "Edit rule" : "New rule";
    public string SaveText => IsEditing ? "Save changes" : "Add rule";
    public bool HasNoRules => Rules.Count == 0;
    public bool ShowClassPicks => MatchType == "DeviceClass";

    public string ValueHint => MatchType switch
    {
        "DeviceClass" => "USB class code as 2 hex digits (08 = mass storage), or a class GUID.",
        "VendorId" => "Vendor ID: 4 hex digits.",
        "VendorProduct" => "Vendor ID and product ID, 4 hex digits each: VVVV:PPPP.",
        _ => "Vendor ID, product ID and the serial number: VVVV:PPPP:SERIAL.",
    };

    public string ValueExample => MatchType switch
    {
        "DeviceClass" => "08",
        "VendorId" => "0951",
        "VendorProduct" => "0951:1666",
        _ => "0951:1666:4C530001230",
    };

    /// <summary>Live check of the value, using the same rules the service applies. Empty until something is typed.</summary>
    public string ValueError => Value.Trim().Length == 0 ? "" : Check() ?? "";

    /// <summary>One plain sentence saying what this rule will do, so it can be checked before saving.</summary>
    public string Summary
    {
        get
        {
            var v = Value.Trim();
            var target = MatchType switch
            {
                "DeviceClass" => v.Length == 0 ? "devices of the chosen class"
                    : Guid.TryParse(v, out _) ? $"devices of class {v}"
                    : $"{UsbClassNames.Describe(v)} devices (class {RuleHex.Norm(v, 2)})",
                "VendorId" => v.Length == 0 ? "all devices from the chosen vendor" : $"all devices from vendor {RuleHex.Norm(v, 4)}",
                "VendorProduct" => v.Length == 0 ? "all devices of the chosen model" : $"all devices with vendor/product {v.ToUpperInvariant()}",
                _ => v.Length == 0 ? "the chosen device" : $"the device {v}",
            };
            var when = Scope == "OnlyWhenLocked" ? "only while USB storage is blocked" : "at all times";
            var text = $"{(Action == "Allow" ? "Allow" : "Block")} {target}, {when}.";
            if (DontLog) text += " Matching devices are not written to the log.";
            return Enabled ? text : text + " (This rule is switched off.)";
        }
    }

    partial void OnEditIdChanged(long value)
    {
        OnPropertyChanged(nameof(IsEditing)); OnPropertyChanged(nameof(FormTitle)); OnPropertyChanged(nameof(SaveText));
        ConfirmingDelete = false;
    }

    partial void OnMatchTypeChanged(string value)
    {
        OnPropertyChanged(nameof(ShowClassPicks)); OnPropertyChanged(nameof(ValueHint)); OnPropertyChanged(nameof(ValueExample));
        OnPropertyChanged(nameof(ValueError)); OnPropertyChanged(nameof(Summary));
    }

    partial void OnValueChanged(string value) { OnPropertyChanged(nameof(ValueError)); OnPropertyChanged(nameof(Summary)); }
    partial void OnActionChanged(string value) => OnPropertyChanged(nameof(Summary));
    partial void OnScopeChanged(string value) => OnPropertyChanged(nameof(Summary));
    partial void OnEnabledChanged(bool value) => OnPropertyChanged(nameof(Summary));
    partial void OnDontLogChanged(bool value) => OnPropertyChanged(nameof(Summary));

    partial void OnSelectedRuleChanged(RuleInfo? value)
    {
        if (value == null) return;
        (EditId, Name, Enabled, Action, MatchType, Value, Scope, Note) = (value.Id, value.Name, value.Enabled, value.Action, value.MatchType, value.Value, value.Scope, value.Note);
        DontLog = value.DontLog;
        ErrorMessage = null;
        ConfirmingDelete = false;
    }

    private string? Check(bool includeName = false)
    {
        if (!Enum.TryParse<BlockMatchType>(MatchType, out var mt)) return "Choose what to match on.";
        return RuleValidator.Validate(new BlockRule { Name = includeName ? Name : "x", MatchType = mt, Value = Value });
    }

    public override async Task LoadAsync()
    {
        await RunAsync(svc.ListRulesAsync, list =>
        {
            Rules.Clear();
            foreach (var r in list) Rules.Add(r);
        });
        OnPropertyChanged(nameof(HasNoRules));
    }

    /// <summary>Fills the form from a device seen in the device log (serial rule when a serial is known).</summary>
    public void PrefillFrom(string? vendorId, string? productId, string? serial)
    {
        NewRule();
        if (!string.IsNullOrWhiteSpace(serial)) { MatchType = "Serial"; Value = $"{vendorId}:{productId}:{serial}"; }
        else { MatchType = "VendorProduct"; Value = $"{vendorId}:{productId}"; }
        Name = $"Device {vendorId}:{productId}";
        InfoMessage = string.IsNullOrWhiteSpace(serial)
            ? "This device reports no serial number, so the rule matches every device with this vendor/product."
            : null;
    }

    [RelayCommand]
    private void NewRule()
    {
        SelectedRule = null;
        (EditId, Name, Enabled, Action, MatchType, Value, Scope, Note) = (0, "", true, "Block", "VendorProduct", "", "Always", null);
        DontLog = false;
        ConfirmingDelete = false;
        Clear();
    }

    /// <summary>The quick-pick buttons for common USB classes.</summary>
    [RelayCommand]
    private void PickValue(string? code)
    {
        if (!string.IsNullOrEmpty(code)) Value = code;
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        Clear();
        // Check here first so the message appears at once; the service still has the final say.
        if (string.IsNullOrWhiteSpace(Name)) { ErrorMessage = "Give the rule a name so you can recognise it later."; return; }
        if (Value.Trim().Length == 0) { ErrorMessage = $"Enter what to match. {ValueHint} Example: {ValueExample}"; return; }
        if (Check(includeName: true) is { } problem) { ErrorMessage = problem; return; }

        var editedId = EditId;
        var rule = new RuleInfo(EditId, Name.Trim(), Enabled, Action, MatchType, Value.Trim(), Scope, string.IsNullOrWhiteSpace(Note) ? null : Note.Trim(), DontLog);
        if (await RunAsync(() => svc.SaveRuleAsync(rule), _ => { }, "Rule saved and applied."))
        {
            await LoadAsync();
            // After a change keep the rule open so the result is visible; after adding, start a clean form.
            if (editedId != 0 && Rules.FirstOrDefault(r => r.Id == editedId) is { } again) SelectedRule = again;
            else NewRule();
            InfoMessage = editedId != 0 ? "Changes saved and applied." : "Rule added and applied.";
        }
    }

    /// <summary>First click only asks "really?"; <see cref="ConfirmDeleteAsync"/> does the work.</summary>
    [RelayCommand]
    private void Delete()
    {
        if (SelectedRule != null) ConfirmingDelete = true;
    }

    [RelayCommand]
    private void CancelDelete() => ConfirmingDelete = false;

    [RelayCommand]
    private async Task ConfirmDeleteAsync()
    {
        if (SelectedRule == null) return;
        var id = SelectedRule.Id;
        if (await RunAsync(() => svc.DeleteRuleAsync(id), _ => { }, "Rule deleted."))
        {
            await LoadAsync();
            NewRule();
            InfoMessage = "Rule deleted.";
        }
    }
}

public sealed partial class DeviceLogViewModel(ISampService svc) : ViewModelBase
{
    [ObservableProperty] private DateTime? _from = null;
    [ObservableProperty] private DateTime? _to = null;
    [ObservableProperty] private int _limit = 200;
    [ObservableProperty] private string _filter = "";
    [ObservableProperty] private DeviceLogRow? _selectedRow;
    [ObservableProperty] private string? _verifyText;

    public ObservableCollection<DeviceLogRow> Rows { get; } = new();
    private List<DeviceLogRow> _all = new();

    /// <summary>(vendorId, productId, serial) — the shell navigates to the rules page.</summary>
    public event Action<string?, string?, string?>? RuleRequested;

    partial void OnFilterChanged(string value) => ApplyFilter();

    public override async Task LoadAsync() =>
        await RunAsync(() => svc.QueryDeviceLogAsync(AppTime.ToUtc(From), AppTime.ToUtc(To), Limit), list =>
        {
            _all = list;
            ApplyFilter();
        });

    private void ApplyFilter()
    {
        Rows.Clear();
        foreach (var r in _all.Where(r => string.IsNullOrWhiteSpace(Filter) ||
                                         r.EventType.Contains(Filter, StringComparison.OrdinalIgnoreCase) ||
                                         r.Payload.Contains(Filter, StringComparison.OrdinalIgnoreCase)))
            Rows.Add(r);
    }

    [RelayCommand]
    private async Task VerifyAsync() =>
        await RunAsync(svc.VerifyDeviceLogAsync, v => VerifyText = VerifyFormatter.Format("Device log", v));

    [RelayCommand]
    private void CreateRuleFromSelected()
    {
        if (SelectedRow == null) { ErrorMessage = "Select a device event first."; return; }
        try
        {
            using var doc = JsonDocument.Parse(SelectedRow.Payload);
            string? Get(string n) => doc.RootElement.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            var vid = Get("vendorId"); var pid = Get("productId");
            if (vid == null || pid == null) { ErrorMessage = "This entry is not a device event."; return; }
            RuleRequested?.Invoke(vid, pid, Get("serial"));
        }
        catch (JsonException)
        {
            ErrorMessage = "This entry is not a device event.";
        }
    }
}

/// <summary>The connections the internet block has stopped: program, destination, host name and how many times.</summary>
public sealed partial class NetworkLogViewModel(ISampService svc) : ViewModelBase
{
    [ObservableProperty] private DateTime? _from = null;
    [ObservableProperty] private DateTime? _to = null;
    [ObservableProperty] private int _limit = 300;
    [ObservableProperty] private string _filter = "";
    [ObservableProperty] private NetBlockRow? _selectedRow;
    [ObservableProperty] private string _view = "All";
    [ObservableProperty] private string _captureText = "";

    public static IReadOnlyList<string> Views { get; } = ["All", "Allowed", "Blocked"];
    public ObservableCollection<NetBlockRow> Rows { get; } = new();
    private List<NetBlockRow> _all = new();

    partial void OnFilterChanged(string value) => ApplyFilter();
    partial void OnViewChanged(string value) => _ = LoadAsync();

    public override async Task LoadAsync()
    {
        var kind = View.ToLowerInvariant();
        await RunAsync(() => svc.QueryNetBlocksAsync(AppTime.ToUtc(From), AppTime.ToUtc(To), Limit, kind), list =>
        {
            _all = list;
            ApplyFilter();
        });
        await LoadCaptureAsync();
    }

    // Read separately so a failure here neither hides the rows nor wipes their messages.
    private async Task LoadCaptureAsync()
    {
        var r = await svc.GetNetCaptureStatusAsync();
        if (!r.Ok) { CaptureText = ""; return; }
        var c = r.Value!;
        CaptureText = c.State switch
        {
            "running" => $"Packet capture is running on {c.Adapters} adapter(s)." + (c.Dropped > 0 ? $" The driver reports {c.Dropped} packets it could not keep up with." : ""),
            "npcap-missing" => "Packet capture is OFF: Npcap is not installed on this PC, so only blocked connections are recorded. Install Npcap (https://npcap.com) and it starts by itself within a minute.",
            "starting" => "Packet capture is starting.",
            _ => "Packet capture is not working: " + (string.IsNullOrWhiteSpace(c.Detail) ? c.State : c.Detail),
        };
    }

    private void ApplyFilter()
    {
        Rows.Clear();
        foreach (var r in _all.Where(r => string.IsNullOrWhiteSpace(Filter)
                                          || r.Process.Contains(Filter, StringComparison.OrdinalIgnoreCase)
                                          || r.Path.Contains(Filter, StringComparison.OrdinalIgnoreCase)
                                          || r.RemoteIp.Contains(Filter, StringComparison.OrdinalIgnoreCase)
                                          || r.Hostname.Contains(Filter, StringComparison.OrdinalIgnoreCase)
                                          || r.RemotePort.ToString().Equals(Filter.Trim())))
            Rows.Add(r);
    }
}

public sealed partial class AuditViewModel(ISampService svc) : ViewModelBase
{
    [ObservableProperty] private string? _integrityDetails;

    public bool HasIntegrityAlert => IntegrityDetails != null;
    partial void OnIntegrityDetailsChanged(string? value) => OnPropertyChanged(nameof(HasIntegrityAlert));

    [RelayCommand]
    private async Task AcknowledgeIntegrityAsync()
    {
        if (await RunAsync(() => svc.AcknowledgeIntegrityAsync(), _ => { }, "Integrity alert acknowledged."))
            await ReloadAsync();
    }

    [ObservableProperty] private int _limit = 200;
    [ObservableProperty] private string? _verifyText;
    public ObservableCollection<AuditRow> Rows { get; } = new();

    public override async Task LoadAsync()
    {
        await RunAsync(() => svc.QueryAuditAsync(Limit), list =>
        {
            Rows.Clear();
            foreach (var r in list) Rows.Add(r);
        });
        var i = await svc.GetIntegrityAsync();
        IntegrityDetails = i is { Ok: true, Value.Alerting: true } ? i.Value!.Details : null;
    }

    [RelayCommand]
    private async Task VerifyAsync() =>
        await RunAsync(svc.VerifyAuditAsync, v => VerifyText = VerifyFormatter.Format("Audit log", v));
}

public static class VerifyFormatter
{
    public static string Format(string what, VerifyInfo v)
    {
        if (!v.IsValid) return $"{what}: INTEGRITY FAILURE at record {v.BrokenAt}. {v.Reason}";
        var warn = v.Warnings is { Count: > 0 } w ? $" {w.Count} warning(s): {string.Join(" ", w.Take(3))}" : "";
        return $"{what}: integrity verified.{warn}";
    }
}

public sealed record TimeZoneOption(string Id, string Name);

public sealed partial class SettingsViewModel(ISampService svc) : ViewModelBase
{
    [ObservableProperty] private string _externalLogPath = "";
    [ObservableProperty] private bool _uninstallPasswordSet;
    [ObservableProperty] private int _retentionDays;
    [ObservableProperty] private string _selectedTimeZoneId = "";

    public IReadOnlyList<TimeZoneOption> TimeZones { get; } =
        new[] { new TimeZoneOption("", $"System default ({TimeZoneInfo.Local.DisplayName})") }
            .Concat(TimeZoneInfo.GetSystemTimeZones().Select(z => new TimeZoneOption(z.Id, z.DisplayName)))
            .ToList();

    // log retention
    [ObservableProperty] private int _retentionDaysInput = LogRetention.DefaultDays;

    // log export (Admin only; the service re-checks the password and the role)
    [ObservableProperty] private string _exportPath = "";
    [ObservableProperty] private DateTime? _exportFrom;
    [ObservableProperty] private DateTime? _exportTo;
    [ObservableProperty] private bool _exportHeartbeats;
    [ObservableProperty] private string _exportPassword = "";

    [ObservableProperty] private string _currentUninstallPassword = "";
    [ObservableProperty] private string _adminLoginPassword = "";
    [ObservableProperty] private string _newUninstallPassword = "";
    [ObservableProperty] private string _confirmUninstallPassword = "";

    public override async Task LoadAsync() =>
        await RunAsync(svc.GetSettingsAsync, s =>
        {
            ExternalLogPath = s.ExternalLogPath ?? "";
            UninstallPasswordSet = s.UninstallPasswordSet;
            RetentionDays = s.RetentionDays;
            RetentionDaysInput = s.RetentionDays;
            SelectedTimeZoneId = s.TimeZoneId ?? "";
            StealthMode = s.StealthMode;
            AppTime.Set(s.TimeZoneId);
        });

    // stealth mode: no "device blocked" popup (devices are still blocked and logged)
    [ObservableProperty] private bool _stealthMode;

    [RelayCommand]
    private async Task SaveStealthModeAsync()
    {
        var on = StealthMode;
        await RunAsync(() => svc.SetStealthModeAsync(on), _ => { },
            on ? "Stealth mode is on. Blocked devices no longer show an alert." : "Stealth mode is off. Blocked devices show an alert again.");
    }

    [RelayCommand]
    private async Task SaveExternalPathAsync() =>
        await RunAsync(() => svc.SetExternalLogPathAsync(ExternalLogPath), _ => { },
            string.IsNullOrWhiteSpace(ExternalLogPath) ? "External log copy disabled." : "External log location saved.");

    [RelayCommand]
    private async Task SaveTimeZoneAsync()
    {
        if (await RunAsync(() => svc.SetTimeZoneAsync(SelectedTimeZoneId ?? ""), _ => { }, "Time zone saved."))
        {
            AppTime.Set(SelectedTimeZoneId);
            InfoMessage = $"Time zone saved. {AppTime.Description}.";
        }
    }

    [RelayCommand]
    private async Task SaveRetentionAsync()
    {
        if (RetentionDaysInput < LogRetention.MinDays || RetentionDaysInput > LogRetention.MaxDays)
        {
            Clear();
            ErrorMessage = $"Keep logs for between {LogRetention.MinDays} and {LogRetention.MaxDays} days.";
            return;
        }
        if (await RunAsync(() => svc.SetLogRetentionAsync(RetentionDaysInput), _ => { }, $"Logs will be kept for {RetentionDaysInput} days."))
            RetentionDays = RetentionDaysInput;
    }

    /// <summary>
    /// Writes the decrypted, readable log to <see cref="ExportPath"/>. The service hands the text over page by page; this app writes the file,
    /// so it is created with the signed-in user's own permissions. A half-written file is removed if anything fails.
    /// </summary>
    [RelayCommand]
    private async Task ExportLogsAsync()
    {
        var path = ExportPath?.Trim() ?? "";
        if (path.Length == 0) { Clear(); ErrorMessage = "Choose where to save the file (Browse…)."; return; }
        if (ExportPassword.Length == 0) { Clear(); ErrorMessage = "Enter your password to export the logs."; return; }
        if (ExportFrom is { } f && ExportTo is { } t && t < f) { Clear(); ErrorMessage = "The 'To' date is before the 'From' date."; return; }

        var password = ExportPassword;
        ExportPassword = "";
        // dates are whole days in the display time zone; 'To' includes its whole day
        var fromUtc = AppTime.ToUtc(ExportFrom?.Date);
        var toUtc = AppTime.ToUtc(ExportTo?.Date.AddDays(1));
        var summary = "";
        var ok = await RunAsync<string>(async () =>
        {
            var started = await svc.StartLogExportAsync(password, fromUtc, toUtc, ExportHeartbeats);
            if (!started.Ok) return Result<string>.Fail(started.Error, started.Code);
            try
            {
                long auditCount = 0, deviceCount = 0, skipped = 0;
                await using (var w = new StreamWriter(path, false, new System.Text.UTF8Encoding(true)))
                {
                    await w.WriteAsync(started.Value!.Header);
                    foreach (var section in new[] { "audit", "device" })
                    {
                        long after = 0;
                        while (true)
                        {
                            var page = await svc.GetLogExportPageAsync(section, after);
                            if (!page.Ok) throw new IOException(page.Error);
                            await w.WriteAsync(page.Value!.Text);
                            if (section == "audit") auditCount += page.Value.Count; else deviceCount += page.Value.Count;
                            skipped += page.Value.Skipped;
                            if (page.Value.Done) break;
                            after = page.Value.Next;
                        }
                    }
                    var finished = await svc.FinishLogExportAsync(auditCount, deviceCount, skipped);
                    if (!finished.Ok) throw new IOException(finished.Error);
                    await w.WriteAsync(finished.Value!.Footer);
                }
                summary = $"Exported {auditCount} audit and {deviceCount} device-log records to {path}. The file is NOT encrypted: protect it and delete it when done.";
                return Result<string>.Success(summary);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                try { File.Delete(path); } catch (Exception) { /* nothing more to do */ }
                return Result<string>.Fail($"The export failed and the partial file was removed: {e.Message}");
            }
        }, _ => { }, null);
        if (ok) InfoMessage = summary;
    }

    [RelayCommand]
    private async Task ChangeUninstallPasswordAsync()
    {
        Clear();
        if (NewUninstallPassword != ConfirmUninstallPassword) { ErrorMessage = "The new uninstall passwords do not match."; return; }
        if (CurrentUninstallPassword.Length == 0 && AdminLoginPassword.Length == 0)
        {
            ErrorMessage = "Enter the current uninstall password, or your own login password if it was forgotten.";
            return;
        }
        var current = CurrentUninstallPassword.Length > 0 ? CurrentUninstallPassword : null;
        var admin = AdminLoginPassword.Length > 0 ? AdminLoginPassword : null;
        var ok = await RunAsync(() => svc.ChangeUninstallPasswordAsync(current, admin, NewUninstallPassword), _ => { }, "Uninstall password changed.");
        CurrentUninstallPassword = AdminLoginPassword = NewUninstallPassword = ConfirmUninstallPassword = "";
        if (ok) await ReloadAsync();
    }
}
