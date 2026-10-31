using System.Windows;
using System.Windows.Input;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using SAMP.App.Core;

namespace SAMP.App.Views;

/// <summary>
/// The "device blocked" popup, drawn by SAMP itself in the bottom-right corner (above the taskbar). Windows' own notifications
/// are not used because users can switch them off or silence them (Do Not Disturb), and this alert must always appear.
/// It never takes keyboard focus, closes by itself after a few seconds, and stays while the mouse is over it.
/// </summary>
public partial class BlockAlertWindow : Window
{
    public static readonly TimeSpan ShowFor = TimeSpan.FromSeconds(9);
    private const double ScreenGap = 4;   // the window already carries a 14 px shadow margin of its own

    private readonly DispatcherTimer _closeTimer = new() { Interval = ShowFor };
    private bool _closing;

    public BlockAlertWindow()
    {
        InitializeComponent();
        _closeTimer.Tick += (_, _) => Dismiss();
        MouseEnter += (_, _) => _closeTimer.Stop();
        MouseLeave += (_, _) => RestartTimer();
        MouseLeftButtonUp += (_, _) => Dismiss();
        SizeChanged += (_, _) => Reposition();
    }

    /// <summary>Shows or refreshes the popup. New devices while it is open just update it and give it a fresh few seconds.</summary>
    public void Display(BlockAlertContent content)
    {
        DataContext = content;
        _closing = false;
        BeginAnimation(OpacityProperty, null);
        Opacity = 1;
        if (!IsVisible) Show();
        UpdateLayout();
        Reposition();
        RestartTimer();
    }

    private void RestartTimer() { _closeTimer.Stop(); _closeTimer.Start(); }

    /// <summary>Bottom-right of the working area (the screen minus the taskbar), so it never sits under the taskbar.</summary>
    private void Reposition()
    {
        var area = SystemParameters.WorkArea;
        Left = area.Right - ActualWidth - ScreenGap;
        Top = area.Bottom - ActualHeight - ScreenGap;
    }

    private void OnCloseClicked(object sender, RoutedEventArgs e)
    {
        e.Handled = true;   // do not also count as a click on the card
        Dismiss();
    }

    private void Dismiss()
    {
        if (_closing) return;
        _closing = true;
        _closeTimer.Stop();
        var fade = new DoubleAnimation(0, TimeSpan.FromMilliseconds(180));
        fade.Completed += (_, _) => { if (_closing) Close(); };
        BeginAnimation(OpacityProperty, fade);
    }

    protected override void OnClosed(EventArgs e)
    {
        _closeTimer.Stop();
        base.OnClosed(e);
    }
}
