using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// WMI enumeration + pnputil enable/disable of USB devices. UNVERIFIED: written from documentation and must be
/// validated on real Windows 10/11 hardware in the Phase 0 spike (see IMPLEMENTATION_PLAN.md section 13.6).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsDeviceController : IDeviceController
{
    private const int ConfigDisabledCode = 22;

    public IReadOnlyList<DeviceInfo> Enumerate()
    {
        var list = new List<DeviceInfo>();
        using var searcher = new ManagementObjectSearcher(
            "SELECT PNPDeviceID, Name, ClassGuid, CompatibleID, Service, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB\\\\VID_%'");
        foreach (ManagementBaseObject o in searcher.Get())
        {
            var id = o["PNPDeviceID"] as string;
            if (string.IsNullOrEmpty(id)) continue;
            var d = Parse(id, o["Name"] as string, o["ClassGuid"] as string, o["CompatibleID"] as string[], o["Service"] as string,
                o["ConfigManagerErrorCode"] is uint c ? (int)c : 0);
            if (d != null) list.Add(d);
        }
        return list;
    }

    public void SetEnabled(string instanceId, bool enabled)
    {
        RequireSafe(instanceId);
        RunPnputil(enabled ? "/enable-device" : "/disable-device", instanceId);
    }

    /// <summary>
    /// A device plugged in while a device-install restriction was active is left with no driver (problem code 28). Lifting the
    /// restriction does not make Windows try again, so the stick stays dead until it is replugged. First ask Windows to restart
    /// the device; if it still has no driver, remove the stale device node and rescan, which installs the driver for the
    /// device that is still plugged in.
    /// </summary>
    public void Revive(string instanceId)
    {
        RequireSafe(instanceId);
        TryPnputil("/restart-device", instanceId);
        if (WaitUntilWorking(instanceId, TimeSpan.FromSeconds(4))) return;
        TryPnputil("/remove-device", instanceId);
        RunPnputil("/scan-devices", null);
    }

    private bool WaitUntilWorking(string instanceId, TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        do
        {
            if (ProblemCodeOf(instanceId) == 0) return true;
            Thread.Sleep(500);
        } while (DateTime.UtcNow < until);
        return ProblemCodeOf(instanceId) == 0;
    }

    private static int? ProblemCodeOf(string instanceId)
    {
        // WQL needs backslashes doubled; the id has already passed SafeInstanceId, so it holds no quote.
        using var searcher = new ManagementObjectSearcher(
            $"SELECT ConfigManagerErrorCode FROM Win32_PnPEntity WHERE PNPDeviceID = '{instanceId.Replace("\\", "\\\\")}'");
        foreach (ManagementBaseObject o in searcher.Get()) return o["ConfigManagerErrorCode"] is uint c ? (int)c : 0;
        return null;   // the device node is gone for the moment (it is being redetected)
    }

    private static void RequireSafe(string instanceId)
    {
        if (!SafeInstanceId().IsMatch(instanceId)) throw new ArgumentException("Unexpected characters in device instance id.", nameof(instanceId));
    }

    private static void TryPnputil(string verb, string? argument)
    {
        try { RunPnputil(verb, argument); }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException) { /* best effort: the caller checks the result */ }
    }

    private static void RunPnputil(string verb, string? argument)
    {
        var psi = new ProcessStartInfo("pnputil.exe")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        psi.ArgumentList.Add(verb);
        if (argument != null) psi.ArgumentList.Add(argument);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Could not start pnputil.");
        p.WaitForExit(15_000);
        if (!p.HasExited) { p.Kill(); throw new TimeoutException("pnputil timed out."); }
        // 0 = ok, 3010 = ok but reboot required
        if (p.ExitCode is not (0 or 3010))
            throw new InvalidOperationException($"pnputil exited with {p.ExitCode}: {p.StandardError.ReadToEnd()}{p.StandardOutput.ReadToEnd()}");
    }

    /// <summary>Parses USB\VID_xxxx&amp;PID_yyyy\SERIAL style instance ids.</summary>
    public static DeviceInfo? Parse(string pnpId, string? name, string? classGuid, string[]? compatibleIds, string? service, int problemCode)
    {
        var m = InstanceRegex().Match(pnpId);
        if (!m.Success) return null;
        var serial = m.Groups["ser"].Value;
        // "&" in the serial position means Windows generated the id: the device has no real serial number.
        if (serial.Contains('&')) serial = "";
        var mass = (compatibleIds ?? []).Any(c => c.Equals(DeviceInstallPolicy.MassStorageCompatibleId, StringComparison.OrdinalIgnoreCase))
                   || string.Equals(service, "USBSTOR", StringComparison.OrdinalIgnoreCase)
                   || string.Equals(service, "UASPStor", StringComparison.OrdinalIgnoreCase);
        return new DeviceInfo(pnpId, m.Groups["vid"].Value.ToUpperInvariant(), m.Groups["pid"].Value.ToUpperInvariant(),
            serial.Length == 0 ? null : serial, mass ? "08" : null, classGuid, name, mass, problemCode != ConfigDisabledCode, problemCode);
    }

    [GeneratedRegex(@"^USB\\VID_(?<vid>[0-9A-Fa-f]{4})&PID_(?<pid>[0-9A-Fa-f]{4})(?:&MI_[0-9A-Fa-f]{2})?\\(?<ser>.+)$")]
    private static partial Regex InstanceRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_&\\\-\.\{\}#@ ]+$")]
    private static partial Regex SafeInstanceId();
}
