using System.Globalization;
using System.Windows.Data;

namespace SAMP.App;

/// <summary>Two-way "is this the chosen option" for RadioButtons bound to a string property (ConverterParameter = the option).</summary>
public sealed class TextEquals : IValueConverter
{
    public static readonly TextEquals Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? parameter : Binding.DoNothing;
}

/// <summary>Readable names for the stored match-type and scope values in the rules list.</summary>
public sealed class RuleLabel : IValueConverter
{
    public static readonly RuleLabel Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => (parameter as string, value as string) switch
    {
        ("match", "DeviceClass") => "Device class",
        ("match", "VendorId") => "Vendor",
        ("match", "VendorProduct") => "Vendor + product",
        ("match", "Serial") => "Serial number",
        ("scope", "OnlyWhenLocked") => "While USB is blocked",
        ("scope", "Always") => "Always",
        _ => value ?? "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
