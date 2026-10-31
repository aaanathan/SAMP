namespace SAMP.Core;

/// <summary>Human-readable names for USB base class codes (usb.org "Defined Class Codes").</summary>
public static class UsbClassNames
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["00"] = "Device-defined",
        ["01"] = "Audio",
        ["02"] = "Communications",
        ["03"] = "Human Interface (keyboard/mouse)",
        ["05"] = "Physical",
        ["06"] = "Imaging (camera/scanner)",
        ["07"] = "Printer",
        ["08"] = "Mass Storage",
        ["09"] = "Hub",
        ["0A"] = "CDC Data",
        ["0B"] = "Smart Card",
        ["0D"] = "Content Security",
        ["0E"] = "Video",
        ["0F"] = "Personal Healthcare",
        ["10"] = "Audio/Video",
        ["11"] = "Billboard",
        ["DC"] = "Diagnostic",
        ["E0"] = "Wireless Controller",
        ["EF"] = "Miscellaneous",
        ["FE"] = "Application-specific",
        ["FF"] = "Vendor-specific",
    };

    /// <summary>"Mass Storage" for "08"; falls back to the mass-storage flag, then to "Unknown".</summary>
    public static string Describe(string? classCode, bool massStorage = false)
    {
        var code = RuleHex.Norm(classCode, 2);
        if (code != null && Names.TryGetValue(code, out var name)) return name;
        if (massStorage) return "Mass Storage";
        return code == null ? "Unknown" : $"Class {code}";
    }
}
