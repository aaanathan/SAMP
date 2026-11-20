using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Windows.Data;

namespace SAMP.App;

/// <summary>
/// Turns a stored JSON payload into readable text for a table cell: {"vendorId":"0951","name":"USB Disk"} becomes one "Vendor Id: 0951" / "Name: USB Disk" line each.
/// ConverterParameter "pretty" gives indented JSON instead (used for the tooltip). Text that is not JSON is shown unchanged.
/// </summary>
public sealed class JsonToText : IValueConverter
{
    public static readonly JsonToText Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var text = value as string;
        if (string.IsNullOrWhiteSpace(text)) return "";
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (parameter as string == "pretty") return JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true });
            var parts = new List<string>();
            Flatten(doc.RootElement, "", parts);
            return parts.Count == 0 ? text : string.Join("\n", parts);
        }
        catch (JsonException) { return text; }
    }

    private static void Flatten(JsonElement e, string prefix, List<string> parts)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var p in e.EnumerateObject()) Flatten(p.Value, prefix.Length == 0 ? Label(p.Name) : $"{prefix} {Label(p.Name)}", parts);
                break;
            case JsonValueKind.Array:
                var scalars = e.EnumerateArray().All(x => x.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array));
                if (scalars) parts.Add($"{prefix}: {string.Join(", ", e.EnumerateArray().Select(Scalar))}");
                else { var i = 1; foreach (var x in e.EnumerateArray()) Flatten(x, $"{prefix} #{i++}", parts); }
                break;
            default:
                parts.Add(prefix.Length == 0 ? Scalar(e) : $"{prefix}: {Scalar(e)}");
                break;
        }
    }

    private static string Scalar(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString() ?? "",
        JsonValueKind.True => "yes",
        JsonValueKind.False => "no",
        JsonValueKind.Null => "-",
        _ => e.GetRawText(),
    };

    /// <summary>"vendorId" / "vendor_id" -> "Vendor Id".</summary>
    private static string Label(string name)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (c is '_' or '.' or '-') { sb.Append(' '); continue; }
            if (i > 0 && char.IsUpper(c) && char.IsLower(name[i - 1])) sb.Append(' ');
            sb.Append(i == 0 || name[i - 1] is '_' or '.' or '-' ? char.ToUpperInvariant(c) : c);
        }
        return sb.ToString();
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
