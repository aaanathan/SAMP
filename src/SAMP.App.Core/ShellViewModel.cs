using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SAMP.Client;
using SAMP.Core;

namespace SAMP.App.Core;

public enum ShellState { Starting, ServiceUnavailable, Setup, Login, Recovery, ChangePassword, Main }

public sealed record NavItem(string Title, ViewModelBase Content);

/// <summary>
/// Owns the whole UI lifecycle. Nothing but Setup/Login is reachable without a session; logout, idle timeout,
/// Windows lock/logoff and a service-side session end all funnel into <see cref="SignOutAsync"/>.
/// </summary>
public sealed partial class ShellViewModel : ViewModelBase
{
    public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromMinutes(15);

    private readonly ISampService _svc;
    private readonly IClock _clock;
    private readonly TimeSpan _idleTimeout;
    private DateTime _lastActivity;

    [ObservableProperty] private ShellState _state = ShellState.Starting;
    [ObservableProperty] private UserInfo? _currentUser;
    [ObservableProperty] private NavItem? _selectedNav;
    [ObservableProperty] private string? _notice;

    public ObservableCollection<NavItem> NavItems { get; } = new();
    public ServiceUnavailableViewModel Unavailable { get; }
    public StartupViewModel Startup { get; } = new();
    private DateTime _lastRetry;

    /// <summary>What the window shows. Main is the shell itself (navigation + current page).</summary>
    public object? Screen => State switch
    {
        ShellState.Setup => Setup,
        ShellState.Login => Login,
        ShellState.Recovery => Recovery,
        ShellState.ChangePassword => ForcedChange,
        ShellState.ServiceUnavailable => Unavailable,
        ShellState.Main => this,
        _ => Startup,
    };

    /// <summary>Devices SAMP has just blocked (a new plug-in, or an attached stick when the block returns). Works on the sign-in screen too.</summary>
    public event Action<IReadOnlyList<BlockAlertInfo>>? DeviceBlocked;

    private static readonly TimeSpan AlertPollEvery = TimeSpan.FromSeconds(3);
    private DateTime _lastAlertPoll = DateTime.MinValue;
    private long _alertCursor = -1;   // -1: not synchronised with the service yet
    private long _noticeCursor = -1;  // the same for "the internet was blocked" notices

    /// <summary>Toast/tray messages such as the 10-minute and 1-minute auto-block warnings.</summary>
    public event Action<string>? Notification;

    partial void OnStateChanged(ShellState value) => OnPropertyChanged(nameof(Screen));
    public SetupViewModel Setup { get; }
    public LoginViewModel Login { get; }
    public ChangePasswordViewModel ForcedChange { get; }
    public RecoveryViewModel Recovery { get; }
    public DashboardViewModel? Dashboard { get; private set; }
    public DeviceLogViewModel? DeviceLog { get; private set; }
    public RulesViewModel? Rules { get; private set; }

    /// <summary>The view sets this to marshal service callbacks onto the UI thread.</summary>
    public Action<Action> UiInvoke { get; set; } = a => a();

    public ShellViewModel(ISampService svc, IClock clock, TimeSpan? idleTimeout = null)
    {
        _svc = svc;
        _clock = clock;
        _idleTimeout = idleTimeout ?? DefaultIdleTimeout;
        _lastActivity = clock.UtcNow;
        Setup = new SetupViewModel(svc, this);
        Login = new LoginViewModel(svc, this);
        Recovery = new RecoveryViewModel(svc, this);
        ForcedChange = new ChangePasswordViewModel(svc, this, forced: true);
        Unavailable = new ServiceUnavailableViewModel(this);
        _svc.SessionExpired += () => UiInvoke(() => _ = HandleSessionEndedAsync());
    }

    partial void OnSelectedNavChanged(NavItem? value)
    {
        if (value != null) _ = value.Content.LoadAsync();
    }

    [RelayCommand]
    public async Task InitializeAsync()
    {
        State = ShellState.Starting;
        var r = await _svc.NeedsSetupAsync();
        if (!r.Ok) { Notice = r.Error; _lastRetry = _clock.UtcNow; State = ShellState.ServiceUnavailable; return; }
        Notice = null;
        State = r.Value ? ShellState.Setup : ShellState.Login;
        if (State == ShellState.Login) await Login.RefreshPublicStatusAsync();
    }

    internal void ShowRecovery()
    {
        Recovery.Reset();
        Notice = null;
        State = ShellState.Recovery;
    }

    internal async Task RecoveryFinishedAsync(string? notice = "Password reset. Sign in with your new password.")
    {
        Notice = notice;
        State = ShellState.Login;
        await Login.RefreshPublicStatusAsync();
    }

    internal async Task SetupCompletedAsync()
    {
        Notice = "Setup complete. Sign in with the administrator account.";
        State = ShellState.Login;
        await Login.RefreshPublicStatusAsync();
    }

    internal void OnLoggedIn(UserInfo user)
    {
        CurrentUser = user;
        _lastActivity = _clock.UtcNow;
        Notice = null;
        if (user.MustChangePassword)
        {
            ForcedChange.Reset();
            State = ShellState.ChangePassword;
            return;
        }
        BuildMain(user);
        State = ShellState.Main;
    }

    internal async Task PasswordChangedAsync()
    {
        // The service revokes every session of a user whose password changed, so sign in again.
        await _svc.LogoutAsync();
        TearDown();
        Notice = "Password changed. Sign in with your new password.";
        State = ShellState.Login;
        await Login.RefreshPublicStatusAsync();
    }

    private void BuildMain(UserInfo user)
    {
        TearDown();
        Dashboard = new DashboardViewModel(_svc, _clock, user);
        Dashboard.Warning += m => Notification?.Invoke(m);
        NavItems.Add(new NavItem("Dashboard", Dashboard));
        // Operators can unblock USB, so they get the Policy page too (with just that control); the rest of it is Admin-only.
        if (user.CanUnblock) NavItems.Add(new NavItem("Policy", new PolicyViewModel(_svc, Dashboard)));
        if (user.IsAdmin)
        {
            Rules = new RulesViewModel(_svc);
            DeviceLog = new DeviceLogViewModel(_svc);
            DeviceLog.RuleRequested += (vid, pid, serial) =>
            {
                Rules.PrefillFrom(vid, pid, serial);
                SelectedNav = NavItems.First(n => n.Content == Rules);
            };
            NavItems.Add(new NavItem("Users", new UsersViewModel(_svc)));
            NavItems.Add(new NavItem("Device Rules", Rules));
            NavItems.Add(new NavItem("Device Log", DeviceLog));
            NavItems.Add(new NavItem("Network Log", new NetworkLogViewModel(_svc)));
            NavItems.Add(new NavItem("Audit Log", new AuditViewModel(_svc)));
            NavItems.Add(new NavItem("Settings", new SettingsViewModel(_svc)));
        }
        NavItems.Add(new NavItem("My Account", new ChangePasswordViewModel(_svc, this, forced: false)));
        SelectedNav = NavItems[0];
    }

    private void TearDown()
    {
        NavItems.Clear();
        SelectedNav = null;
        Dashboard = null;
        Rules = null;
        DeviceLog = null;
        CurrentUser = null;
    }

    // ---- sign-out paths ----------------------------------------------------------------------------

    [RelayCommand]
    public Task LogoutAsync() => SignOutAsync("You have been signed out.");

    /// <summary>Windows session locked / user logged off / fast-user-switch.</summary>
    public Task OnSessionLockedAsync() => SignOutAsync("Signed out because the Windows session was locked.");

    public async Task SignOutAsync(string notice)
    {
        if (State is not (ShellState.Main or ShellState.ChangePassword)) return;
        await _svc.LogoutAsync();
        TearDown();
        Login.Reset();
        Notice = notice;
        State = ShellState.Login;
        await Login.RefreshPublicStatusAsync();
    }

    private Task HandleSessionEndedAsync()
    {
        if (State is not (ShellState.Main or ShellState.ChangePassword)) return Task.CompletedTask;
        TearDown();
        Login.Reset();
        Notice = "Your session has ended. Please sign in again.";
        State = ShellState.Login;
        return Login.RefreshPublicStatusAsync();
    }

    // ---- "device blocked" alerts -------------------------------------------------------------------

    /// <summary>
    /// Used when the service started this app to show some alerts: carry on from the last one shown, so a device blocked a moment later
    /// is still announced instead of being absorbed by the first poll.
    /// </summary>
    public void ContinueAlertsFrom(long lastShownId)
    {
        if (lastShownId > _alertCursor) _alertCursor = lastShownId;
    }

    private async Task PollBlockAlertsAsync()
    {
        if (State is ShellState.Starting or ShellState.ServiceUnavailable) { _alertCursor = -1; _noticeCursor = -1; return; }   // resynchronise once it is back
        var now = _clock.UtcNow;
        if (now - _lastAlertPoll < AlertPollEvery) return;
        _lastAlertPoll = now;

        await PollNetNoticesAsync();
        var r = await _svc.GetBlockAlertsAsync(_alertCursor);
        if (!r.Ok) return;
        var latest = Math.Max(r.Value!.LatestId, r.Value.Alerts.Count > 0 ? r.Value.Alerts.Max(a => a.Id) : 0);

        // First contact, or the service restarted (its ids start again from 1): just note where it is. Never replay old alerts.
        if (_alertCursor < 0 || latest < _alertCursor) { _alertCursor = latest; return; }

        _alertCursor = latest;
        if (r.Value.Alerts.Count > 0) DeviceBlocked?.Invoke(r.Value.Alerts);
    }

    /// <summary>"The internet is now blocked" notices become a Windows notification (the tray balloon).</summary>
    private async Task PollNetNoticesAsync()
    {
        var r = await _svc.GetNetNoticesAsync(_noticeCursor);
        if (!r.Ok) return;
        var latest = Math.Max(r.Value!.LatestId, r.Value.Notices.Count > 0 ? r.Value.Notices.Max(n => n.Id) : 0);
        if (_noticeCursor < 0 || latest < _noticeCursor) { _noticeCursor = latest; return; }   // first contact / service restarted: never replay
        _noticeCursor = latest;
        foreach (var n in r.Value.Notices) Notification?.Invoke(n.Text);
    }

    // ---- idle handling -----------------------------------------------------------------------------

    /// <summary>Call on any user input.</summary>
    public void NotifyActivity() => _lastActivity = _clock.UtcNow;

    /// <summary>Call about once a second from a UI timer.</summary>
    public async Task TickAsync()
    {
        await PollBlockAlertsAsync();
        if (State == ShellState.ServiceUnavailable && _clock.UtcNow - _lastRetry >= TimeSpan.FromSeconds(10))
        {
            _lastRetry = _clock.UtcNow;
            await InitializeAsync();
            return;
        }
        if (State != ShellState.Main) return;
        if (_clock.UtcNow - _lastActivity >= _idleTimeout)
        {
            await SignOutAsync("Signed out due to inactivity.");
            return;
        }
        if (Dashboard != null) await Dashboard.TickAsync();
    }
}
