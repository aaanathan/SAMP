using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// The alert popup is drawn by the SAMP app, which is not always running (it is closed, never started, or its autostart entry was removed).
/// When a device is blocked and the app is not running in the signed-in user's session, the relay starts it with the alerts attached.
/// When it is running it already polls the service, so the relay does nothing. Alerts that arrive close together are sent as one.
/// </summary>
public sealed class AlertRelay : IDisposable
{
    public static readonly TimeSpan DefaultDelay = TimeSpan.FromSeconds(1.5);

    private readonly Func<bool> _uiRunning;
    private readonly Func<string, bool> _startUi;
    private readonly TimeSpan _delay;
    private readonly Timer _timer;
    private readonly List<DeviceBlockAlert> _pending = new();
    private readonly object _lock = new();

    /// <param name="uiRunning">True when the app is running for the user who is signed in (or when there is nobody to show anything to).</param>
    /// <param name="startUi">Starts the app in that user's session with the given alert payload; returns whether it was started.</param>
    /// <param name="delay">How long to wait for more alerts before sending. <see cref="Timeout.InfiniteTimeSpan"/> = only on <see cref="Flush"/> (tests).</param>
    public AlertRelay(Func<bool> uiRunning, Func<string, bool> startUi, TimeSpan? delay = null)
    {
        _uiRunning = uiRunning; _startUi = startUi; _delay = delay ?? DefaultDelay;
        _timer = new Timer(_ => Flush());
    }

    public void OnAlert(DeviceBlockAlert alert)
    {
        lock (_lock) _pending.Add(alert);
        if (_delay != Timeout.InfiniteTimeSpan) _timer.Change(_delay, Timeout.InfiniteTimeSpan);
    }

    /// <returns>True when the app had to be started.</returns>
    public bool Flush()
    {
        List<DeviceBlockAlert> batch;
        lock (_lock) { batch = _pending.ToList(); _pending.Clear(); }
        if (batch.Count == 0) return false;
        try
        {
            if (_uiRunning()) return false;   // the running app will pick them up on its next poll
            return _startUi(BlockAlertPayload.Encode(batch));
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return false;   // best effort: the alert is still in the service's list for any app that starts later
        }
    }

    public void Dispose() => _timer.Dispose();
}
