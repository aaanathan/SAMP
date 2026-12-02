using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SAMP.Core;
using SAMP.Usb;

namespace SAMP.Cleanup;

public sealed record CleanupOptions(bool KeepData, bool Force, string? AppDir);

/// <summary>
/// Forced, complete removal of SAMP from a PC whose normal uninstall cannot run (damaged install, lost password helper, services that
/// will not stop). It ends the protected services (as SYSTEM, the only account the service lock-down allows), takes the USB and
/// internet restrictions off the machine, deletes the program folder, the data, the registry entries and the shortcuts, and
/// then checks what is left. It is a last resort and bypasses the uninstall password on purpose: it is not installed on PCs, IT keeps it.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CleanupEngine(Action<string> say)
{
    private const string AppId = "{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}";
    private static readonly string[] ServiceNames = ["SAMPMonitor", "SAMPService"];   // monitor first: it supervises the main service
    private static readonly string[] ProcessNames = ["SAMP.Monitor.exe", "SAMP.Service.exe", "SAMP.exe", "SAMP.UninstallGuard.exe", "SAMP.Repair.exe"];
    private const string SystemTask = "SAMPCleanupStep";

    private readonly List<string> _leftovers = new();
    private bool _rebootNeeded;

    /// <returns>0 = everything removed, 1 = something is left (see the summary), 2 = refused.</returns>
    public int Run(CleanupOptions o)
    {
        var appDir = (o.AppDir ?? ExistingAppDir() ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SAMP")).TrimEnd('\\');
        say($"SAMP forced removal. Program folder: {appDir}");
        if (!IsSafeToDelete(appDir)) { say($"REFUSED: '{appDir}' does not look like a SAMP folder, so it will not be deleted. Use --app-dir with the right folder."); return 2; }

        // "Running" is not enough to call it healthy: a service that crashes at start is restarted by Windows again and again and
        // reads as running or starting half the time. Only a service that actually answers on its pipe is left to the normal uninstall.
        if (!o.Force && ServiceState("SAMPService") == "RUNNING" && File.Exists(Path.Combine(appDir, "SAMP.Service.exe")))
        {
            if (ServiceAnswers())
            {
                say("SAMP is installed and running normally. Remove it with Settings > Apps > SAMP > Uninstall (it asks for the uninstall password).");
                say("If you really must remove it without the password, run this tool again with --force.");
                return 2;
            }
            say("The SAMP service is installed but does not answer (it is stopped, starting over and over, or crashing). Treating the installation as damaged.");
        }

        Step("1/8  Stopping and removing the SAMP services and programs (as SYSTEM)");
        StopAsSystem();

        Step("2/8  Taking the USB and internet restrictions off this PC");
        RestorePolicy();

        Step("3/8  Removing scheduled tasks left by SAMP tools");
        foreach (var t in new[] { "SAMPRepairStart", SystemTask }) Run("schtasks.exe", $"/Delete /TN {t} /F");

        Step("4/8  Deleting the program folder");
        DeleteFolder(appDir);

        Step(o.KeepData ? "5/8  Keeping the data folders (--keep-data)" : "5/8  Deleting the data folders (accounts, passwords, logs, anchors)");
        if (!o.KeepData)
            foreach (var name in new[] { "SAMP", "SAMP.Anchor", "SAMP.Provision", "SAMP.Repair" })
                DeleteFolder(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), name));

        Step("6/8  Removing registry entries");
        RemoveRegistry();

        Step("7/8  Removing shortcuts");
        RemoveShortcuts();

        Step("8/8  Checking that nothing is left");
        return Verify(appDir, o.KeepData);
    }

    private void Step(string text) { say(""); say(text); }

    // ---- safety --------------------------------------------------------------------------------------------

    /// <summary>Never recurse-delete a drive root, a Windows folder or any folder that is not clearly SAMP's.</summary>
    public static bool IsSafeToDelete(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string full;
        try { full = Path.GetFullPath(path).TrimEnd('\\'); } catch (ArgumentException) { return false; }
        if (full.Length <= 3) return false;   // "C:" or "C:\"
        var blocked = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        };
        if (blocked.Any(b => !string.IsNullOrEmpty(b) && string.Equals(b.TrimEnd('\\'), full, StringComparison.OrdinalIgnoreCase))) return false;
        var name = Path.GetFileName(full);
        return name.StartsWith("SAMP", StringComparison.OrdinalIgnoreCase)
            || File.Exists(Path.Combine(full, "SAMP.Service.exe")) || File.Exists(Path.Combine(full, "SAMP.exe"));
    }

    private static string? ExistingAppDir()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var k = hive.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Uninstall\{AppId}_is1");
            if (k?.GetValue("Inno Setup: App Path") is string p && p.Length > 0) return p;
        }
        return null;
    }

    // ---- 1. services and processes -------------------------------------------------------------------------

    /// <summary>
    /// The services refuse stop/delete from Administrators (their lock-down), so a one-shot task runs the commands as SYSTEM.
    /// Deleting comes first: a service marked for deletion cannot be restarted by its partner or by its failure actions.
    /// </summary>
    private void StopAsSystem()
    {
        var script = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", "samp-cleanup.cmd");
        var lines = new List<string> { "@echo off" };
        lines.AddRange(ServiceNames.Select(n => $"sc.exe delete {n}"));
        lines.AddRange(ServiceNames.Select(n => $"sc.exe stop {n}"));
        lines.AddRange(ProcessNames.Select(p => $"taskkill.exe /F /T /IM {p}"));
        try { File.WriteAllLines(script, lines); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { say($"Could not write {script}: {e.Message}"); return; }

        try
        {
            if (Run("schtasks.exe", $"/Create /TN {SystemTask} /TR \"cmd.exe /c {script}\" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F") != 0)
            { say("Could not create the one-shot SYSTEM task; trying as administrator instead."); AdminFallback(); return; }
            Run("schtasks.exe", $"/Run /TN {SystemTask}");
            for (var i = 0; i < 30; i++)
            {
                Thread.Sleep(1000);
                if (ServiceNames.All(n => !ServiceExists(n)) && ProcessNames.All(p => !IsRunning(p))) break;
            }
        }
        finally { try { File.Delete(script); } catch (IOException) { } catch (UnauthorizedAccessException) { } }

        AdminFallback();   // anything the SYSTEM task did not manage (harmless if it all worked)
        foreach (var n in ServiceNames)
        {
            if (!ServiceExists(n)) say($"  {n}: removed.");
            else { say($"  {n}: still registered (Windows keeps it 'marked for deletion' until a restart)."); _rebootNeeded = true; }
        }
        foreach (var p in ProcessNames.Where(IsRunning)) say($"  {p}: still running.");
    }

    private void AdminFallback()
    {
        foreach (var n in ServiceNames.Where(ServiceExists)) { Run("sc.exe", $"delete {n}"); Run("sc.exe", $"stop {n}"); }
        foreach (var p in ProcessNames.Where(IsRunning)) Run("taskkill.exe", $"/F /T /IM {p}");
    }

    // ---- 2. policy -----------------------------------------------------------------------------------------

    /// <summary>The same clean-up the uninstaller does: delete the device policy, take the internet block out, re-enable disabled devices.</summary>
    private void RestorePolicy()
    {
        try { new RegistryUsbBlocker(new WindowsRegistryAccess()).Apply(globalBlocked: false, Array.Empty<BlockRule>()); say("  USB policy removed."); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException or InvalidOperationException) { say("  USB policy: " + e.Message); _leftovers.Add("USB policy"); }
        try { new WindowsFirewallBlocker().Apply(blocked: false, blockedAddresses: ""); say("  Internet block removed."); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException or InvalidOperationException or COMException) { say("  Internet block: " + e.Message); _leftovers.Add("Internet block"); }
        try
        {
            var devices = new WindowsDeviceController();
            var n = 0;
            foreach (var d in devices.Enumerate().Where(d => !d.Enabled && d.InstanceId != null)) { devices.SetEnabled(d.InstanceId!, true); n++; }
            say($"  Devices re-enabled: {n}.");
        }
        catch (Exception e) when (e is InvalidOperationException or System.Management.ManagementException or ArgumentException or TimeoutException)
        { say("  Device re-enable: " + e.Message); }
    }

    // ---- 4/5. folders --------------------------------------------------------------------------------------

    private void DeleteFolder(string dir)
    {
        if (!Directory.Exists(dir)) { say($"  {dir}: not present."); return; }
        if (!IsSafeToDelete(dir) && !dir.Contains("SAMP", StringComparison.OrdinalIgnoreCase)) { say($"  {dir}: skipped (not a SAMP folder)."); return; }

        // The folders were locked to SYSTEM: take ownership and give Administrators full control first.
        Run("takeown.exe", $"/F \"{dir}\" /R /D Y");
        Run("icacls.exe", $"\"{dir}\" /grant *S-1-5-32-544:(OI)(CI)F /T /C");
        for (var i = 0; i < 5 && Directory.Exists(dir); i++)
        {
            try { Directory.Delete(dir, recursive: true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(1000); }
        }
        if (Directory.Exists(dir)) Run("cmd.exe", $"/c rd /s /q \"{dir}\"");
        if (!Directory.Exists(dir)) { say($"  {dir}: deleted."); return; }

        // Something still holds files: have Windows delete them at the next restart.
        var queued = 0;
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)) if (Native.DeleteOnReboot(f)) queued++;
        foreach (var d in Directory.EnumerateDirectories(dir, "*", SearchOption.AllDirectories).OrderByDescending(d => d.Length)) Native.DeleteOnReboot(d);
        Native.DeleteOnReboot(dir);
        say($"  {dir}: could not be fully deleted now; {queued} item(s) are queued for deletion at the next restart.");
        _rebootNeeded = true;
        _leftovers.Add(dir);
    }

    // ---- 6. registry ---------------------------------------------------------------------------------------

    private void RemoveRegistry()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            Delete(hive, $@"Software\Microsoft\Windows\CurrentVersion\Uninstall\{AppId}_is1", $"uninstall entry ({view})");
            using var run = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (run?.GetValue("SAMP") != null) { run.DeleteValue("SAMP", throwOnMissingValue: false); say($"  sign-in start entry ({view}) removed."); }
        }
        using var h = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (var n in ServiceNames) Delete(h, $@"SYSTEM\CurrentControlSet\Services\{n}", $"service key {n}");
        Delete(h, @"SYSTEM\CurrentControlSet\Services\EventLog\Application\SAMP", "event-log source");
    }

    private void Delete(RegistryKey hive, string subKey, string what)
    {
        try
        {
            using var k = hive.OpenSubKey(subKey);
            if (k == null) return;
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException) { }
        try { hive.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false); say($"  {what} removed."); }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { say($"  {what}: {e.Message}"); }
    }

    // ---- 7. shortcuts --------------------------------------------------------------------------------------

    private void RemoveShortcuts()
    {
        var files = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "SAMP.lnk"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "SAMP - StandAlone Machine Protector.lnk"),
        };
        foreach (var f in files.Where(File.Exists))
        {
            try { File.Delete(f); say($"  {f} removed."); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { say($"  {f}: {e.Message}"); _leftovers.Add(f); }
        }
    }

    // ---- 8. verify -----------------------------------------------------------------------------------------

    private int Verify(string appDir, bool keepData)
    {
        var left = new List<string>(_leftovers);
        var stillListed = ServiceNames.Where(ServiceExists).ToList();
        if (stillListed.Count > 0) _rebootNeeded = true;   // Windows drops a deleted service from its list only at the next start
        left.AddRange(stillListed.Select(n => $"service {n} (still listed by Windows)"));
        left.AddRange(ProcessNames.Where(IsRunning).Select(p => $"process {p}"));
        if (Directory.Exists(appDir)) left.Add(appDir);
        if (!keepData)
        {
            var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            left.AddRange(new[] { "SAMP", "SAMP.Anchor", "SAMP.Provision" }.Select(n => Path.Combine(pd, n)).Where(Directory.Exists));
        }
        left = left.Distinct().ToList();
        say("");
        if (left.Count == 0)
        {
            say("SAMP has been removed completely. This PC is back to its normal state; no restart is needed.");
            return 0;
        }
        say("Left over:");
        foreach (var l in left) say("  - " + l);
        say(_rebootNeeded
            ? "Restart the PC: Windows finishes removing the marked services and queued files at the next start. Run this tool again afterwards to confirm."
            : "Run this tool again; if the same items remain, send this output to IT.");
        return 1;
    }

    // ---- helpers -------------------------------------------------------------------------------------------

    /// <summary>True when the SAMP service serves its pipe, i.e. it really started and is working.</summary>
    private static bool ServiceAnswers()
    {
        try
        {
            using var pipe = new System.IO.Pipes.NamedPipeClientStream(".", "samp-ui", System.IO.Pipes.PipeDirection.InOut);
            pipe.Connect(3000);
            return true;
        }
        catch (Exception e) when (e is TimeoutException or IOException or UnauthorizedAccessException) { return false; }
    }

    private static string ServiceState(string name)
    {
        var (rc, text) = Capture("sc.exe", $"query {name}");
        if (rc == 1060) return "";
        return text.Contains("RUNNING", StringComparison.Ordinal) ? "RUNNING" : "OTHER";
    }

    /// <summary>
    /// True while the service is registered either on disk (registry) or in the running service manager. Deleting the registry key
    /// alone leaves the service listed in memory until the next restart, and setup refuses to install while it is listed (sc: 1060 = does not exist).
    /// </summary>
    private static bool ServiceExists(string name) =>
        Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}") != null
        || Run("sc.exe", $"query {name}") != 1060;

    private static bool IsRunning(string exe) => Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)).Length > 0;

    private static int Run(string file, string arguments) => Capture(file, arguments).Rc;

    private static (int Rc, string Text) Capture(string file, string arguments)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, file), arguments)
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEndAsync();
        var error = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(60_000))
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            return (-1, "(timed out)");
        }
        Task.WaitAll([output, error], 5_000);
        return (p.ExitCode, (output.IsCompletedSuccessfully ? output.Result : "") + (error.IsCompletedSuccessfully ? error.Result : ""));
    }
}

internal static partial class Native
{
    [LibraryImport("kernel32.dll", EntryPoint = "MoveFileExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveFileEx(string existing, string? target, uint flags);

    private const uint MovefileDelayUntilReboot = 0x4;

    internal static bool DeleteOnReboot(string path) => MoveFileEx(path, null, MovefileDelayUntilReboot);
}
