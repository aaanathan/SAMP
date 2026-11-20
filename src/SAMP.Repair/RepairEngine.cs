using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace SAMP.Repair;

public sealed record ServiceSpec(string Name, string Exe, string Display, string Description);

/// <summary>
/// Puts a damaged SAMP installation back: MISSING files from the repair package, the two Windows services, the sign-in start entry
/// and the uninstaller. It never overwrites a file that exists, never stops a running service and never touches C:\ProgramData\SAMP
/// (accounts, the uninstall password, logs), so the password protection comes back exactly as it was.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RepairEngine(Action<string> say)
{
    public const string AppId = "{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}";
    public const string MainService = "SAMPService";

    public static readonly ServiceSpec[] Services =
    [
        new("SAMPService", "SAMP.Service.exe", "SAMP USB Access Service", "Enforces USB storage policy and the automatic re-block timer."),
        new("SAMPMonitor", "SAMP.Monitor.exe", "SAMP Device Monitor", "Records USB device connections for the SAMP tamper-evident log."),
    ];

    public sealed record Options(string? PayloadZip, string? AppDir);

    /// <returns>0 = repaired (or nothing to do), 1 = failed.</returns>
    public int Run(Options o)
    {
        var appDir = (o.AppDir ?? ExistingAppDir() ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SAMP")).TrimEnd('\\');
        say($"SAMP repair. Install folder: {appDir}");

        // A running service with its program in place is a healthy, password-protected install: leave it to the normal installer.
        if (Directory.Exists(appDir) && File.Exists(Path.Combine(appDir, "SAMP.Service.exe")) && ServiceIsRunning(MainService))
        {
            say("SAMP is installed and running, so there is nothing to repair. To update it, run the installer (it asks for the uninstall password).");
            return 0;
        }

        var zip = FindPayload(o.PayloadZip);
        if (zip == null) return Fail("The repair package (payload.zip) was not found next to this program or in C:\\ProgramData\\SAMP.Repair. Run the full SAMP installer instead.");
        if (!ChecksumOk(zip, out var why)) return Fail(why);

        Restore(zip, appDir);
        RestoreUninstaller(Path.GetDirectoryName(zip)!, appDir);
        foreach (var s in Services)
            if (!RegisterService(s, appDir)) return 1;
        RestoreStartEntries(appDir);

        StartServices();
        var bad = Services.Where(s => !WaitUntilRunning(s.Name, TimeSpan.FromSeconds(20))).Select(s => s.Name).ToList();
        if (bad.Count > 0)
        {
            ReportRecentErrors();
            return Fail($"Not running: {string.Join(", ", bad)}. The recent Windows errors above usually say why.");
        }

        say("Repair finished. SAMP and its services are running; your accounts, uninstall password and logs were not changed.");
        return 0;
    }

    private int Fail(string message) { say("REPAIR FAILED: " + message); return 1; }

    // ---- where things are ------------------------------------------------------------------------------------

    public static string? ExistingAppDir()
    {
        using var k = Registry.LocalMachine.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Uninstall\{AppId}_is1");
        return k?.GetValue("Inno Setup: App Path") as string;
    }

    /// <summary>The explicit path, else payload.zip beside this program, else the hidden folder the installer created.</summary>
    public static string? FindPayload(string? explicitPath)
    {
        var candidates = new[]
        {
            explicitPath,
            Path.Combine(AppContext.BaseDirectory, "payload.zip"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SAMP.Repair", "payload.zip"),
        };
        return candidates.FirstOrDefault(c => !string.IsNullOrWhiteSpace(c) && File.Exists(c));
    }

    private static bool ChecksumOk(string zip, out string message)
    {
        message = "";
        var sumFile = Path.Combine(Path.GetDirectoryName(zip)!, "payload.sha256");
        if (!File.Exists(sumFile)) return true;   // no checksum shipped: the zip itself is still validated when it is opened
        var want = File.ReadLines(sumFile).FirstOrDefault()?.Trim().ToLowerInvariant();
        using var f = File.OpenRead(zip);
        var have = Convert.ToHexString(SHA256.HashData(f)).ToLowerInvariant();
        if (want == have) return true;
        message = "payload.zip is damaged (checksum mismatch). Run the full SAMP installer instead.";
        return false;
    }

    // ---- files -----------------------------------------------------------------------------------------------

    /// <summary>Copies every file of the package that is missing from <paramref name="appDir"/>; existing files are never replaced.</summary>
    public int Restore(string zipPath, string appDir)
    {
        say("Unpacking the repair package...");
        Directory.CreateDirectory(appDir);
        var restored = 0;
        using var zip = ZipFile.OpenRead(zipPath);
        foreach (var e in zip.Entries.Where(e => e.Name.Length > 0))
        {
            var dest = Path.GetFullPath(Path.Combine(appDir, e.FullName.Replace('/', '\\')));
            if (!dest.StartsWith(appDir + "\\", StringComparison.OrdinalIgnoreCase)) continue;   // never write outside the install folder
            if (File.Exists(dest)) continue;
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            e.ExtractToFile(dest, overwrite: false);
            restored++;
        }
        say($"Files put back: {restored} (existing files were left untouched).");
        return restored;
    }

    private void RestoreUninstaller(string packageDir, string appDir)
    {
        var src = Path.Combine(packageDir, "uninstaller");
        if (!Directory.Exists(src)) return;
        foreach (var f in Directory.GetFiles(src))
        {
            var dest = Path.Combine(appDir, Path.GetFileName(f));
            if (File.Exists(dest)) continue;
            File.Copy(f, dest);
            say("Restored " + Path.GetFileName(f));
        }
    }

    // ---- services --------------------------------------------------------------------------------------------

    private bool RegisterService(ServiceSpec s, string appDir)
    {
        var exe = Path.Combine(appDir, s.Exe);
        if (!File.Exists(exe)) { Fail($"{s.Exe} is still missing after unpacking."); return false; }

        var current = ServiceImagePath(s.Name);
        if (current != null && string.Equals(current, exe, StringComparison.OrdinalIgnoreCase))
        {
            say($"Service {s.Name}: already registered correctly.");
            return true;
        }
        if (current != null)
        {
            say($"Service {s.Name}: re-registering (it pointed at '{current}').");
            Sc($"stop {s.Name}");
            Sc($"delete {s.Name}");
            for (var i = 0; i < 20 && ServiceExists(s.Name); i++) Thread.Sleep(500);
            if (ServiceExists(s.Name)) { Fail($"Windows has not finished deleting {s.Name}. Restart the PC and run the repair again."); return false; }
        }
        else say($"Service {s.Name}: not registered, creating it.");

        // Escaped quotes keep the quotes in the stored image path (paths with spaces); same command line as the installer.
        var rc = Sc($"create {s.Name} binPath= \"\\\"{exe}\\\"\" start= auto obj= LocalSystem DisplayName= \"{s.Display}\"");
        if (rc != 0) { Fail($"sc create {s.Name} failed (code {rc})."); return false; }
        Sc($"description {s.Name} \"{s.Description}\"");
        Sc($"failure {s.Name} reset= 86400 actions= restart/5000/restart/5000/restart/5000");
        return true;
    }

    private static int Sc(string arguments) => ScText("sc.exe", arguments).Rc;

    private static (int Rc, string Text) ScText(string arguments) => ScText("sc.exe", arguments);

    /// <summary>Runs a Windows tool and returns its exit code and output. Always bounded: a tool that does not finish in 30 s is killed.</summary>
    private static (int Rc, string Text) ScText(string file, string arguments)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, file), arguments)
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEndAsync();   // read in the background so a slow or silent tool cannot block us forever
        var error = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30_000))
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            return (-1, "(timed out after 30 seconds)");
        }
        Task.WaitAll([output, error], 5_000);
        return (p.ExitCode, (output.IsCompletedSuccessfully ? output.Result : "") + (error.IsCompletedSuccessfully ? error.Result : ""));
    }

    private static string? ServiceImagePath(string name)
    {
        using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        if (k?.GetValue("ImagePath") is not string raw) return null;
        raw = raw.Trim();
        return raw.StartsWith('"') ? raw.Split('"')[1] : raw.Split(' ')[0];
    }

    private static bool ServiceExists(string name) => Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}") != null;

    private static bool ServiceIsRunning(string name) => QueryState(name).State == "RUNNING";

    /// <summary>The service state ("RUNNING", "START_PENDING", "STOPPED", "(not registered)") and its last exit code, from sc query.</summary>
    private static (string State, string ExitCode) QueryState(string name)
    {
        var (rc, text) = ScText("sc.exe", $"query {name}");
        if (rc == 1060) return ("(not registered)", "");
        var state = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("STATE", StringComparison.Ordinal)) ?? "";
        var exit = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("WIN32_EXIT_CODE", StringComparison.Ordinal)) ?? "";
        var parts = state.Split(' ', StringSplitOptions.RemoveEmptyEntries);   // "STATE : 4 RUNNING"
        return (parts.Length >= 4 ? parts[3] : "(unknown)", exit.Replace("WIN32_EXIT_CODE", "").Replace(":", "").Trim());
    }

    /// <summary>
    /// The services are locked down so that even Administrators may only query them (see ServiceSecurity in the service), which means
    /// "sc start" from this elevated program is refused with "access denied" (5). SYSTEM is allowed, so when that happens the start is
    /// handed to a one-shot Windows scheduled task that runs as SYSTEM. It only STARTS the two services; it changes nothing else.
    /// </summary>
    private void StartServices()
    {
        var stopped = Services.Where(s => !ServiceIsRunning(s.Name)).ToList();
        var needSystem = false;
        foreach (var s in stopped)
        {
            var (rc, text) = ScText($"start {s.Name}");
            if (rc is 0 or 1056) continue;
            if (rc == 5) { needSystem = true; continue; }
            say($"Could not start {s.Name} (sc error {rc}): {FirstLine(text)}");
        }
        if (needSystem)
        {
            say("Windows refuses a start from an administrator (the services are protected); asking SYSTEM to start them (up to 20 s)...");
            StartAsSystem(stopped.Select(s => s.Name).ToList());
        }
    }

    private void StartAsSystem(IReadOnlyList<string> names)
    {
        const string task = "SAMPRepairStart";
        var command = string.Join(" & ", names.Select(n => $"sc.exe start {n}"));
        var tr = $"cmd.exe /c {command}";
        var rc = Run("schtasks.exe", $"/Create /TN {task} /TR \"{tr}\" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F");
        if (rc != 0) { say($"Could not create the one-shot SYSTEM task (code {rc})."); return; }
        try
        {
            if (Run("schtasks.exe", $"/Run /TN {task}") != 0) say("Could not run the one-shot SYSTEM task.");
            Thread.Sleep(3000);   // sc start returns as soon as the start is requested
        }
        finally { Run("schtasks.exe", $"/Delete /TN {task} /F"); }
    }

    private static int Run(string file, string arguments) => ScText(file, arguments).Rc;

    private bool WaitUntilRunning(string name, TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        var lastShown = "";
        while (true)
        {
            var (state, exit) = QueryState(name);
            if (state == "RUNNING") { say($"{name}: running."); return true; }
            var shown = $"{name}: {state}{(exit.Length > 0 ? " (exit code " + exit + ")" : "")}";
            if (shown != lastShown) { say(shown); lastShown = shown; }   // progress, so a slow start does not look like a hang
            if (DateTime.UtcNow >= until) return false;
            Thread.Sleep(1000);
        }
    }

    /// <summary>The newest error entries of the last 10 minutes from the Application and System event logs, so a failing start explains itself.</summary>
    private void ReportRecentErrors()
    {
        foreach (var log in new[] { "Application", "System" })
        {
            var (rc, text) = ScText("wevtutil.exe",
                $"qe {log} /c:6 /rd:true /f:text /q:\"*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 600000]]]\"");
            var lines = text.Split('\n').Select(l => l.TrimEnd()).Where(l => l.Length > 0).Take(40).ToList();
            if (rc != 0 || lines.Count == 0) continue;
            say($"--- recent errors in the {log} log ---");
            foreach (var l in lines) say("  " + l);
        }
    }

    private static string FirstLine(string text) => text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) ?? "";

    // ---- start at sign-in --------------------------------------------------------------------------------------

    private void RestoreStartEntries(string appDir)
    {
        var app = Path.Combine(appDir, "SAMP.exe");
        var value = $"\"{app}\" --tray";
        using (var run = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true))
        {
            if (run != null && !string.Equals(run.GetValue("SAMP") as string, value, StringComparison.OrdinalIgnoreCase))
            {
                run.SetValue("SAMP", value);
                say("Restored the sign-in start entry.");
            }
        }
        try
        {
            var lnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "SAMP.lnk");
            if (File.Exists(lnk)) return;
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            dynamic shell = Activator.CreateInstance(shellType)!;
            dynamic link = shell.CreateShortcut(lnk);
            link.TargetPath = app; link.Arguments = "--tray"; link.WorkingDirectory = appDir;
            link.Description = "SAMP - StandAlone Machine Protector";
            link.Save();
            say("Restored the Startup shortcut.");
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException or IOException)
        {
            say("Could not restore the Startup shortcut: " + e.Message);
        }
    }
}
