using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SAMP.Client;

namespace SAMP.App.Core;

/// <summary>
/// The Policy page: block / unblock controls and the auto-block timing for USB storage and the internet, in one place.
/// Live state, countdowns and the unblock commands belong to the <see cref="DashboardViewModel"/> (which the Dashboard
/// tiles share); the timing and internet policy settings are Admin-only and live here.
/// </summary>
public sealed partial class PolicyViewModel(ISampService svc, DashboardViewModel dashboard) : ViewModelBase
{
    public DashboardViewModel Dashboard { get; } = dashboard;
    public bool IsAdmin => Dashboard.User.IsAdmin;

    // ---- the shared IT unlock code (Admin) ----
    [ObservableProperty] private string _totpPassword = "";
    [ObservableProperty] private string _totpSecret = "";
    [ObservableProperty] private string _totpCode = "";
    [ObservableProperty] private int _totpPeriodSeconds = 300;

    [RelayCommand]
    private async Task SaveTotpAsync()
    {
        Clear();
        if (string.IsNullOrEmpty(TotpPassword)) { ErrorMessage = "Re-enter your password to change the IT unlock code."; return; }
        if (string.IsNullOrWhiteSpace(TotpSecret)) { ErrorMessage = "Enter the shared key (from the TOTP_QR folder)."; return; }
        if (!DashboardViewModel.LooksLikeCode(TotpCode.Trim())) { ErrorMessage = "Enter the 6-digit code your authenticator app shows for this key."; return; }

        var (pw, secret, code, period) = (TotpPassword, TotpSecret.Trim(), TotpCode.Trim(), TotpPeriodSeconds);
        TotpPassword = ""; TotpCode = "";
        if (await RunAsync(() => svc.ProvisionTotpAsync(pw, secret, period, code), _ => { },
                "IT unlock code saved. Operators now need it, with their password, to unblock."))
        {
            TotpSecret = "";
            await Dashboard.RefreshAsync();
        }
    }

    [RelayCommand]
    private async Task ClearTotpAsync()
    {
        Clear();
        if (string.IsNullOrEmpty(TotpPassword)) { ErrorMessage = "Re-enter your password to remove the IT unlock code."; return; }
        var pw = TotpPassword;
        TotpPassword = "";
        if (await RunAsync(() => svc.ClearTotpAsync(pw), _ => { }, "IT unlock code removed. Operators unblock USB with their password only for USB and the internet."))
            await Dashboard.RefreshAsync();
    }

    // ---- USB auto-block timing ----
    [ObservableProperty] private int _durationMinutes = 120;
    [ObservableProperty] private int _maxMinutes = 1440;
    [ObservableProperty] private bool _applyToCurrent;

    // ---- internet policy ----
    [ObservableProperty] private bool _internetEnabled;
    [ObservableProperty] private int _internetDurationMinutes = 120;
    [ObservableProperty] private int _internetMaxMinutes = 1440;
    [ObservableProperty] private bool _internetApplyToCurrent;
    [ObservableProperty] private string _allowedNetworks = "";
    [ObservableProperty] private string _builtInNetworks = "";
    [ObservableProperty] private bool _logWindowsTraffic;
    private string _defaultNetworks = "";

    public override async Task LoadAsync()
    {
        await Dashboard.RefreshAsync();
        if (!IsAdmin) return;   // the settings calls are Admin-only; an Operator just uses the unblock controls
        await RunAsync(svc.GetSettingsAsync, s =>
        {
            DurationMinutes = s.DurationMinutes;
            MaxMinutes = s.MaxMinutes;
        });
        await LoadInternetAsync();
    }

    [RelayCommand]
    private async Task SaveDurationAsync()
    {
        if (await RunAsync(() => svc.SetDurationAsync(DurationMinutes, ApplyToCurrent), _ => { }, "USB auto-block duration saved."))
            await ReloadAndRefreshAsync();
    }

    [RelayCommand]
    private async Task SaveMaxAsync()
    {
        if (await RunAsync(() => svc.SetMaxAsync(MaxMinutes), _ => { }, "Maximum USB unblock duration saved."))
            await ReloadAndRefreshAsync();
    }

    // Read separately (and without RunAsync) so a failure here neither hides the other settings nor wipes their messages.
    private async Task LoadInternetAsync()
    {
        var r = await svc.GetInternetSettingsAsync();
        if (!r.Ok) { ErrorMessage ??= r.Error; return; }
        var s = r.Value!;
        InternetEnabled = s.Enabled;
        InternetDurationMinutes = s.DurationMinutes;
        InternetMaxMinutes = s.MaxMinutes;
        AllowedNetworks = s.AllowedNetworks;
        BuiltInNetworks = s.BuiltInNetworks;
        _defaultNetworks = s.DefaultNetworks;
        LogWindowsTraffic = s.LogWindowsTraffic;
    }

    [RelayCommand]
    private async Task SaveNetLogAsync()
    {
        var on = LogWindowsTraffic;
        await RunAsync(() => svc.SetNetLogWindowsTrafficAsync(on), _ => { },
            on ? "The Network Log now also records connections made by Windows itself."
               : "The Network Log now hides connections made by Windows itself.");
    }

    [RelayCommand]
    private async Task SaveInternetEnabledAsync()
    {
        var enable = InternetEnabled;
        if (await RunAsync(() => svc.SetInternetEnabledAsync(enable), _ => { },
                enable ? "Internet control is on. The internet is now blocked; unblock it below."
                       : "Internet control is off. SAMP no longer manages the internet."))
            await ReloadAndRefreshAsync(internetOnly: true);
    }

    [RelayCommand]
    private async Task SaveInternetDurationAsync()
    {
        if (await RunAsync(() => svc.SetInternetDurationAsync(InternetDurationMinutes, InternetApplyToCurrent), _ => { }, "Internet unblock duration saved."))
            await ReloadAndRefreshAsync(internetOnly: true);
    }

    [RelayCommand]
    private async Task SaveInternetMaxAsync()
    {
        if (await RunAsync(() => svc.SetInternetMaxAsync(InternetMaxMinutes), _ => { }, "Maximum internet unblock duration saved."))
            await ReloadAndRefreshAsync(internetOnly: true);
    }

    [RelayCommand]
    private async Task SaveNetworksAsync()
    {
        if (await RunAsync(() => svc.SetInternetNetworksAsync(AllowedNetworks), _ => { }, "Allowed networks saved and applied."))
            await LoadInternetAsync();
    }

    [RelayCommand]
    private void ResetNetworks() => AllowedNetworks = _defaultNetworks;

    /// <summary>Re-reads the settings and refreshes the shared status so the Dashboard tiles and limits match what was just saved.</summary>
    private async Task ReloadAndRefreshAsync(bool internetOnly = false)
    {
        var info = InfoMessage;
        if (internetOnly) await LoadInternetAsync();
        else
        {
            await RunAsync(svc.GetSettingsAsync, s => { DurationMinutes = s.DurationMinutes; MaxMinutes = s.MaxMinutes; });
            await LoadInternetAsync();
        }
        await Dashboard.RefreshAsync();
        if (ErrorMessage == null) InfoMessage = info;
    }
}
