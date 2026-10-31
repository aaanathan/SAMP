using System.Globalization;
using System.Windows.Data;
using SAMP.App.Core;

namespace SAMP.App;

/// <summary>Shows a stored UTC timestamp in the time zone chosen in Settings.</summary>
public sealed class UtcToDisplay : IValueConverter
{
    public static readonly UtcToDisplay Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is DateTime utc ? AppTime.ToDisplay(utc).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
