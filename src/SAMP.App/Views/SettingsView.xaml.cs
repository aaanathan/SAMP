using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using SAMP.App.Core;

namespace SAMP.App.Views;

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();

    private void OnBrowseExport(object sender, RoutedEventArgs e)
    {
        if (DataContext is not SettingsViewModel vm) return;
        var dialog = new SaveFileDialog
        {
            Title = "Save the exported logs",
            Filter = "Text file (*.txt)|*.txt",
            DefaultExt = ".txt",
            FileName = $"SAMP-logs-{DateTime.Now:yyyyMMdd-HHmm}.txt",
            OverwritePrompt = true,
        };
        if (dialog.ShowDialog() == true) vm.ExportPath = dialog.FileName;
    }
}
