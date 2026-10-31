using SAMP.App.Core;
using SAMP.App.Views;
using SAMP.Client;

namespace SAMP.App;

/// <summary>Owns the one popup. While it is open, further blocked devices are added to it instead of stacking more windows.</summary>
public sealed class BlockAlertPresenter
{
    private const int KeepAtMost = 50;
    private readonly List<BlockAlertInfo> _showing = new();
    private BlockAlertWindow? _window;

    /// <summary>Must be called on the UI thread (the shell's tick is).</summary>
    public void Show(IReadOnlyList<BlockAlertInfo> alerts)
    {
        if (alerts.Count == 0) return;
        if (_window is null) _showing.Clear();
        _showing.AddRange(alerts);
        if (_showing.Count > KeepAtMost) _showing.RemoveRange(0, _showing.Count - KeepAtMost);

        if (_window is null)
        {
            _window = new BlockAlertWindow();
            _window.Closed += (_, _) => { _window = null; _showing.Clear(); };
        }
        _window.Display(BlockAlertText.Format(_showing));
    }
}
