using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SAMP.Client;
using SAMP.Core;

namespace SAMP.App.Core;

/// <summary>One line of the dashboard's "recent changes" list.</summary>
public sealed record HistoryItem(DateTime LocalTime, string Who, string Change, string Details);

/// <summary>One row of the read-only device activity table, already in display time.</summary>
public sealed record DeviceActivityItem(DateTime LocalTime, string Event, string Decision, string Device, string Serial,
    string Class, string Id, string Reason);

public sealed partial class DashboardViewModel : ViewModelBase
{
    public static readonly TimeSpan TenMinutes = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan OneMinute = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan RefreshEvery = TimeSpan.FromSeconds(15);

    private readonly ISampService _svc;
    private readonly IClock _clock;
    private DateTime? _expiresUtc;
    private DateTime _lastRefresh = DateTime.MinValue;
    private bool _warned10, _warned1;

    [ObservableProperty] private bool _isBlocked = true;
    [ObservableProperty] private string _statusText = "Loading…";
    [ObservableProperty] private string _countdownText = "";
    [ObservableProperty] private int _selectedMinutes = UnblockManagerDefaults.Minutes;
    [ObservableProperty] private int _maxSelectableMinutes = UnblockManagerDefaults.Minutes;
    [ObservableProperty] private string _reauthPassword = "";
    [ObservableProperty] private bool _integrityAlert;
    [ObservableProperty] private bool _untilReboot;
    [ObservableProperty] private bool _untilRebootActive;

    // ---- the shared IT unlock code: Operators type it (with their password) to unblock; Admins need only their password ----
    [ObservableProperty] private bool _totpProvisioned;
    [ObservableProperty] private bool _totpRequired;
    [ObservableProperty] private string _usbCode = "";
    [ObservableProperty] private string _internetCode = "";

    /// <summary>Six digits, nothing else (what an authenticator app shows).</summary>
    public static bool LooksLikeCode(string? text) => text is { Length: 6 } && text.All(char.IsAsciiDigit);

    // ---- internet access (Admins control it, Operators too once the IT code is set up; everyone sees the state) ----
    [ObservableProperty] private bool _internetEnabled;
    [ObservableProperty] private bool _internetBlocked = true;
    [ObservableProperty] private bool _internetUntilRebootActive;
    [ObservableProperty] private string _internetStatusText = "";
    [ObservableProperty] private string _internetCountdownText = "";
    [ObservableProperty] private int _internetMinutes = 120;
    [ObservableProperty] private int _maxInternetMinutes = 1440;
    [ObservableProperty] private bool _internetUntilReboot;
    [ObservableProperty] private string _internetReauthPassword = "";
    private DateTime? _internetExpiresUtc;

    /// <summary>"Off" (not managed), "Blocked" (green) or "Allowed" (red); drives the tile colour.</summary>
    public string InternetState => !InternetEnabled ? "Off" : InternetBlocked ? "Blocked" : "Allowed";
    public bool ShowInternetTile => InternetEnabled || User.IsAdmin;
    /// <summary>Admins and Operators. Operators also need the IT unlock code once it is set up (the service enforces that).</summary>
    public bool CanControlInternet => User.IsAdmin || User.Role == "Operator";
    public bool ShowInternetControls => CanControlInternet && InternetEnabled;
    /// <summary>Only Admins choose the duration; everyone else gets the one set on the Policy page and sees it read-only.</summary>
    public bool InternetMinutesEnabled => User.IsAdmin && !InternetUntilReboot;
    partial void OnInternetEnabledChanged(bool value) { OnPropertyChanged(nameof(InternetState)); OnPropertyChanged(nameof(ShowInternetTile)); OnPropertyChanged(nameof(ShowInternetControls)); }
    partial void OnTotpProvisionedChanged(bool value) { OnPropertyChanged(nameof(CanControlInternet)); OnPropertyChanged(nameof(ShowInternetControls)); }
    partial void OnInternetBlockedChanged(bool value) => OnPropertyChanged(nameof(InternetState));
    partial void OnInternetUntilRebootChanged(bool value) => OnPropertyChanged(nameof(InternetMinutesEnabled));
    [ObservableProperty] private int _connectedTotal;
    [ObservableProperty] private int _disconnectedTotal;
    [ObservableProperty] private int _connectedToday;
    [ObservableProperty] private int _disconnectedToday;

    public static IReadOnlyList<string> DeviceFilters { get; } = new[] { "All events", "Connected", "Disconnected", "Allowed", "Blocked" };
    [ObservableProperty] private string _selectedDeviceFilter = "All events";
    public ObservableCollection<DeviceActivityItem> Devices { get; } = new();
    private List<DeviceActivityItem> _allDevices = new();
    private DateTime _lastDevices = DateTime.MinValue;
    private static readonly TimeSpan DevicesEvery = TimeSpan.FromSeconds(15);
    partial void OnSelectedDeviceFilterChanged(string value) => ApplyDeviceFilter();

    private DateTime _lastHistory = DateTime.MinValue;
    private static readonly TimeSpan HistoryEvery = TimeSpan.FromSeconds(30);

    /// <summary>The audit log is Admin-only on the service, so only Admins get the change history. Device activity is for everyone.</summary>
    public bool ShowHistory => User.IsAdmin;
    public ObservableCollection<HistoryItem> History { get; } = new();

    private static readonly Dictionary<string, string> ChangeNames = new()
    {
        ["usb.unblock"] = "USB unblocked",
        ["usb.block"] = "USB blocked",
        ["usb.autoblock"] = "USB blocked automatically",
        ["net.unblock"] = "Internet unblocked",
        ["net.block"] = "Internet blocked",
        ["net.autoblock"] = "Internet blocked automatically",
        ["net.enabled"] = "Internet control turned on",
        ["net.disabled"] = "Internet control turned off",
        ["settings.net_duration"] = "Internet unblock duration changed",
        ["settings.net_max"] = "Internet maximum duration changed",
        ["settings.net_networks"] = "Allowed networks changed",
        ["totp.accepted"] = "IT unlock code accepted",
        ["totp.provisioned"] = "IT unlock code set up",
        ["totp.cleared"] = "IT unlock code removed",
        ["device.revived"] = "Blocked device brought back",
        ["tamper.drift"] = "Tamper detected - re-blocked",
        ["settings.unblock_duration"] = "Unblock duration changed",
        ["settings.max_unblock"] = "Maximum duration changed",
        ["settings.external_log_path"] = "External log location changed",
        ["user.create"] = "User created",
        ["user.disable"] = "User disabled",
        ["user.enable"] = "User enabled",
        ["user.role"] = "User role changed",
        ["integrity.failed"] = "Integrity check failed",
        ["integrity.recovered"] = "Integrity recovered",
        ["integrity.acknowledged"] = "Integrity alert acknowledged",
        ["maintenance.begin"] = "Maintenance window opened",
    };

    public UserInfo User { get; }

    public const string ProductName = "SAMP - StandAlone Machine Protector";

    /// <summary>"Good morning, Alex" - the greeting follows the display time zone's hour of day.</summary>
    public string WelcomeText
    {
        get
        {
            var hour = AppTime.ToDisplay(_clock.UtcNow).Hour;
            var greeting = hour < 12 ? "Good morning" : hour < 17 ? "Good afternoon" : "Good evening";
            var name = string.IsNullOrWhiteSpace(User.DisplayName) ? User.Username : User.DisplayName;
            return $"{greeting}, {name}";
        }
    }
    public string RoleText => User.Role switch
    {
        "Admin" => "Signed in as Administrator",
        "Operator" => "Signed in as Operator",
        _ => "Signed in as Viewer",
    };
    public bool CanChangeState => User.CanUnblock;
    /// <summary>"Until reboot" has no time limit, so only Admins may choose it.</summary>
    public bool CanUntilReboot => User.IsAdmin;
    public bool MinutesEnabled => User.IsAdmin && !UntilReboot;
    partial void OnUntilRebootChanged(bool value) => OnPropertyChanged(nameof(MinutesEnabled));

    /// <summary>Raised once at 10 minutes and once at 1 minute remaining, for toast/tray notifications.</summary>
    public event Action<string>? Warning;

    public DashboardViewModel(ISampService svc, IClock clock, UserInfo user)
    {
        _svc = svc;
        _clock = clock;
        User = user;
    }

    public override async Task LoadAsync()
    {
        OnPropertyChanged(nameof(WelcomeText));
        await RefreshAsync();
        await LoadDevicesAsync(force: true);
        await LoadHistoryAsync(force: true);
    }

    private async Task LoadHistoryAsync(bool force = false)
    {
        if (!ShowHistory) return;
        var now = _clock.UtcNow;
        if (!force && now - _lastHistory < HistoryEvery) return;
        _lastHistory = now;

        var users = new Dictionary<long, string>();
        var ul = await _svc.ListUsersAsync();
        if (ul.Ok) foreach (var u in ul.Value!) users[u.Id] = u.DisplayName.Length > 0 ? u.DisplayName : u.Username;

        var audit = await _svc.QueryAuditAsync(200);
        if (audit.Ok)
        {
            History.Clear();
            foreach (var r in audit.Value!
                         .Where(r => !r.Action.StartsWith("login.") && r.Action != "logout" && !r.Action.StartsWith("uninstall.") && !r.Action.StartsWith("password.") && !r.Action.StartsWith("recovery."))
                         .Take(15))
            {
                var who = r.UserId is { } id && users.TryGetValue(id, out var n) ? n : r.UserName ?? "System";
                History.Add(new HistoryItem(AppTime.ToDisplay(r.TimestampUtc), who,
                    ChangeNames.TryGetValue(r.Action, out var friendly) ? friendly : r.Action, r.Details ?? ""));
            }
        }
    }

    /// <summary>Connections, removals and allow/block decisions for every user (read-only).</summary>
    private async Task LoadDevicesAsync(bool force = false)
    {
        var now = _clock.UtcNow;
        if (!force && now - _lastDevices < DevicesEvery) return;
        _lastDevices = now;

        var r = await _svc.QueryDeviceEventsAsync(500);
        if (!r.Ok) return;

        var today = AppTime.ToDisplay(now).Date;
        int c = 0, d = 0, ct = 0, dt = 0;
        var items = new List<DeviceActivityItem>(r.Value!.Count);
        foreach (var e in r.Value!)
        {
            var local = AppTime.ToDisplay(e.TimestampUtc);
            var isToday = local.Date == today;
            if (e.EventName == "Connected") { c++; if (isToday) ct++; }
            else if (e.EventName == "Disconnected") { d++; if (isToday) dt++; }
            var id = e.VendorId != null && e.ProductId != null ? $"{e.VendorId}:{e.ProductId}" : "";
            items.Add(new DeviceActivityItem(local, e.EventName, e.Decision.Length == 0 ? "—" : e.Decision, e.Name,
                e.Serial.Length == 0 ? "—" : e.Serial, e.ClassName, id, e.Reason));
        }
        ConnectedTotal = c; DisconnectedTotal = d; ConnectedToday = ct; DisconnectedToday = dt;
        _allDevices = items;
        ApplyDeviceFilter();
    }

    private void ApplyDeviceFilter()
    {
        Devices.Clear();
        foreach (var i in _allDevices.Where(i => SelectedDeviceFilter switch
                 {
                     "Connected" => i.Event == "Connected",
                     "Disconnected" => i.Event == "Disconnected",
                     "Allowed" => i.Decision == "Allowed",
                     "Blocked" => i.Decision == "Blocked",
                     _ => true,
                 }))
            Devices.Add(i);
    }

    public async Task RefreshAsync()
    {
        _lastRefresh = _clock.UtcNow;
        await RefreshTotpAsync();
        await RefreshInternetAsync();
        await RefreshLoadAsync();
        var r = await _svc.GetStatusAsync();
        if (!r.Ok) { ErrorMessage = r.Error; return; }
        var s = r.Value!;
        IsBlocked = s.IsBlocked;
        IntegrityAlert = s.IntegrityAlert;
        AppTime.Set(s.TimeZoneId);   // every user gets the Admin-chosen display zone with the status
        UntilRebootActive = !s.IsBlocked && s.UntilReboot;
        _expiresUtc = s.IsBlocked || s.UntilReboot ? null : s.ExpiresAtUtc;
        MaxSelectableMinutes = User.IsAdmin ? s.MaxMinutes : s.DurationMinutes;
        if (IsBlocked)
        {
            _warned10 = _warned1 = false;
            if (!User.IsAdmin || SelectedMinutes <= 0 || SelectedMinutes > MaxSelectableMinutes) SelectedMinutes = Math.Min(s.DurationMinutes, MaxSelectableMinutes);
        }
        UpdateTexts();
    }

    /// <summary>Called every second by the UI timer; the countdown is derived locally, state is re-read every 15 s.</summary>
    public async Task TickAsync()
    {
        var now = _clock.UtcNow;
        if (_expiresUtc is { } exp)
        {
            var left = exp - now;
            if (left <= OneMinute && !_warned1) { _warned1 = true; _warned10 = true; Warning?.Invoke("USB storage will be blocked in less than 1 minute."); }
            else if (left <= TenMinutes && left > OneMinute && !_warned10) { _warned10 = true; Warning?.Invoke($"USB storage will be blocked in {Math.Ceiling(left.TotalMinutes):0} minutes."); }
            if (left <= TimeSpan.Zero) { await RefreshAsync(); return; }
        }
        if (_internetExpiresUtc is { } iexp && iexp <= now) { await RefreshAsync(); return; }
        if (now - _lastRefresh >= RefreshEvery) await RefreshAsync();
        await LoadDevicesAsync();
        await LoadHistoryAsync();
        UpdateTexts();
        UpdateInternetTexts();
    }

    // ---- memory load: what SAMP's own processes use (shown to every role) ----
    [ObservableProperty] private string _agentMemoryText = "…";
    [ObservableProperty] private string _systemMemoryText = "";

    public static string FormatBytes(long bytes) =>
        bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.0} GB" : $"{bytes / (double)(1L << 20):0} MB";

    private async Task RefreshLoadAsync()
    {
        var r = await _svc.GetSystemLoadAsync();
        if (!r.Ok) return;   // an older service: the tile just keeps its last text
        var l = r.Value!;
        AgentMemoryText = FormatBytes(l.AgentBytes);
        SystemMemoryText = string.IsNullOrEmpty(l.Breakdown) ? "SAMP programs only" : $"SAMP only: {l.Breakdown}";
    }

    private async Task RefreshTotpAsync()
    {
        var r = await _svc.GetTotpStatusAsync();
        if (!r.Ok) return;   // an older service: no IT code, everything behaves as before
        TotpProvisioned = r.Value!.Provisioned;
        TotpRequired = r.Value.RequiredForYou;
    }

    private async Task RefreshInternetAsync()
    {
        var r = await _svc.GetInternetStatusAsync();
        if (!r.Ok) return;   // an older service without the feature: the tile simply stays hidden
        var s = r.Value!;
        InternetEnabled = s.Enabled;
        InternetBlocked = s.IsBlocked;
        InternetUntilRebootActive = s.Enabled && !s.IsBlocked && s.UntilReboot;
        _internetExpiresUtc = s.Enabled && !s.IsBlocked && !s.UntilReboot ? s.ExpiresAtUtc : null;
        MaxInternetMinutes = User.IsAdmin ? s.MaxMinutes : s.DurationMinutes;   // Operators get the configured duration only
        if (s.IsBlocked && (!User.IsAdmin || InternetMinutes < 5 || InternetMinutes > s.MaxMinutes)) InternetMinutes = Math.Min(s.DurationMinutes, s.MaxMinutes);
        UpdateInternetTexts();
    }

    private void UpdateInternetTexts()
    {
        if (!InternetEnabled) { InternetStatusText = "Not managed"; InternetCountdownText = "Turn it on in Settings"; return; }
        if (InternetBlocked) { InternetStatusText = "Internet is BLOCKED"; InternetCountdownText = "Local network unaffected"; return; }
        InternetStatusText = "Internet is ALLOWED";
        if (InternetUntilRebootActive) { InternetCountdownText = "Blocks again at restart"; return; }
        var left = (_internetExpiresUtc ?? _clock.UtcNow) - _clock.UtcNow;
        if (left < TimeSpan.Zero) left = TimeSpan.Zero;
        InternetCountdownText = $"Blocks in {(int)left.TotalHours:00}:{left.Minutes:00}:{left.Seconds:00}";
    }

    [RelayCommand]
    private async Task UnblockInternetAsync()
    {
        Clear();
        if (!ShowInternetControls) { ErrorMessage = NoInternetAccessMessage(); return; }
        if (string.IsNullOrEmpty(InternetReauthPassword)) { ErrorMessage = "Re-enter your password to unblock the internet."; return; }
        if (TotpRequired && !LooksLikeCode(InternetCode.Trim())) { ErrorMessage = "Enter the 6-digit code from the IT Admin."; return; }
        if (InternetUntilReboot && !CanUntilReboot) { ErrorMessage = "Only an Admin can unblock until reboot."; return; }
        if (!InternetUntilReboot && (InternetMinutes < 5 || InternetMinutes > MaxInternetMinutes))
        {
            ErrorMessage = $"Choose between 5 and {MaxInternetMinutes} minutes.";
            return;
        }

        // The service checks the password (and an Operator's code); a wrong one comes back as the error shown here.
        var pw = InternetReauthPassword;
        var code = TotpRequired ? InternetCode.Trim() : null;
        InternetReauthPassword = "";
        InternetCode = "";

        var untilReboot = InternetUntilReboot;
        if (await RunAsync(() => _svc.UnblockInternetAsync(untilReboot ? null : InternetMinutes, untilReboot, pw, code), _ => { },
                untilReboot ? "Internet unblocked until this PC restarts." : "Internet unblocked."))
        {
            InternetUntilReboot = false;
            await RefreshAsync();
        }
    }

    private string NoInternetAccessMessage() =>
        CanControlInternet ? "Internet control is turned off. An Admin can turn it on in Settings."
                           : "Your role cannot change internet access.";

    [RelayCommand]
    private async Task BlockInternetNowAsync()
    {
        if (!ShowInternetControls) { ErrorMessage = NoInternetAccessMessage(); return; }
        if (await RunAsync(() => _svc.BlockInternetAsync(), _ => { }, "Internet blocked."))
            await RefreshAsync();
    }

    private void UpdateTexts()
    {
        if (IsBlocked)
        {
            StatusText = "USB storage is BLOCKED";
            CountdownText = "";
            return;
        }
        if (UntilRebootActive)
        {
            StatusText = "USB storage is UNBLOCKED";
            CountdownText = "Blocks again when this PC restarts";
            return;
        }
        var left = (_expiresUtc ?? _clock.UtcNow) - _clock.UtcNow;
        if (left < TimeSpan.Zero) left = TimeSpan.Zero;
        StatusText = "USB storage is UNBLOCKED";
        CountdownText = $"Blocks automatically in {(int)left.TotalHours:00}:{left.Minutes:00}:{left.Seconds:00}";
    }

    [RelayCommand]
    private async Task UnblockAsync()
    {
        Clear();
        if (!CanChangeState) { ErrorMessage = "Your role cannot change USB access."; return; }
        if (string.IsNullOrEmpty(ReauthPassword)) { ErrorMessage = "Re-enter your password to unblock USB storage."; return; }
        if (TotpRequired && !LooksLikeCode(UsbCode.Trim())) { ErrorMessage = "Enter the 6-digit code from the IT Admin."; return; }
        if (UntilReboot && !CanUntilReboot) { ErrorMessage = "Only an Admin can unblock until reboot."; return; }
        if (!UntilReboot && (SelectedMinutes < 5 || SelectedMinutes > MaxSelectableMinutes))
        {
            ErrorMessage = $"Choose between 5 and {MaxSelectableMinutes} minutes.";
            return;
        }

        // The service checks the password (and an Operator's code); a wrong one comes back as the error shown here.
        var pw = ReauthPassword;
        var code = TotpRequired ? UsbCode.Trim() : null;
        ReauthPassword = "";
        UsbCode = "";

        var untilReboot = UntilReboot;
        if (await RunAsync(() => _svc.UnblockAsync(untilReboot ? null : SelectedMinutes, untilReboot, pw, code), _ => { },
                untilReboot ? "USB storage unblocked until this PC restarts." : "USB storage unblocked."))
        {
            UntilReboot = false;
            await RefreshAsync();
            await LoadDevicesAsync(force: true);
            await LoadHistoryAsync(force: true);
        }
    }

    [RelayCommand]
    private async Task BlockNowAsync()
    {
        if (!CanChangeState) { ErrorMessage = "Your role cannot change USB access."; return; }
        if (await RunAsync(() => _svc.BlockAsync(), _ => { }, "USB storage blocked."))
        {
            await RefreshAsync();
            await LoadDevicesAsync(force: true);
            await LoadHistoryAsync(force: true);
        }
    }
}

internal static class UnblockManagerDefaults
{
    public const int Minutes = 120;
}
