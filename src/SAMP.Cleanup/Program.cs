using System.Runtime.Versioning;
using SAMP.Cleanup;

// SAMP.Cleanup.exe [--yes] [--keep-data] [--force] [--app-dir <folder>] [--no-pause]
// Forced, complete removal of SAMP when the normal uninstall cannot run. Needs administrator rights (Windows asks).
//   --yes        do not ask for confirmation (for scripts)
//   --keep-data  keep C:\ProgramData\SAMP* (accounts, uninstall password, logs); everything else is still removed
//   --force      proceed even though SAMP is installed and running normally (normally this tool refuses; use the real uninstaller)
// Exit codes: 0 removed, 1 something is left (see the summary), 2 refused or not Windows.
return Main2(args);

[SupportedOSPlatform("windows")]
static int Run(CleanupOptions options, bool yes, string logFile)
{
    void Say(string m)
    {
        Console.WriteLine(m);
        try { File.AppendAllText(logFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {m}{Environment.NewLine}"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    if (!yes)
    {
        Console.WriteLine("This will FORCE-REMOVE SAMP from this PC without asking for the uninstall password:");
        Console.WriteLine("  - stops and deletes the SAMP services, removes the USB and internet restrictions");
        Console.WriteLine(options.KeepData ? "  - deletes the program files (the data in C:\\ProgramData is kept)"
                                           : "  - deletes the program files AND all SAMP data (accounts, passwords, logs)");
        Console.Write("Type REMOVE to continue: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "REMOVE", StringComparison.Ordinal)) { Console.WriteLine("Cancelled. Nothing was changed."); return 2; }
    }
    try { return new CleanupEngine(Say).Run(options); }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
    {
        Say("REMOVAL FAILED: " + e.Message);
        return 1;
    }
}

static int Main2(string[] args)
{
    if (!OperatingSystem.IsWindows()) { Console.Error.WriteLine("SAMP.Cleanup runs on Windows only."); return 2; }
    string? Value(string name) { var i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
    if (args.Contains("--help") || args.Contains("-?")) { Console.WriteLine("SAMP.Cleanup.exe [--yes] [--keep-data] [--force] [--app-dir <folder>] [--no-pause]"); return 0; }

    // The log goes to the elevated user's temp folder, because the SAMP folders in ProgramData are about to be deleted.
    var log = Path.Combine(Path.GetTempPath(), "samp-cleanup.log");
    Console.WriteLine($"Log: {log}");
    var code = Run(new CleanupOptions(args.Contains("--keep-data"), args.Contains("--force"), Value("--app-dir")), args.Contains("--yes"), log);
    if (!args.Contains("--no-pause") && !Console.IsInputRedirected)
    {
        Console.WriteLine();
        Console.Write("Press any key to close...");
        Console.ReadKey(true);
    }
    return code;
}
