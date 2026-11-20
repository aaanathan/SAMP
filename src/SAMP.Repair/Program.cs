using System.Runtime.Versioning;
using SAMP.Repair;

// SAMP.Repair.exe [--payload <payload.zip>] [--app-dir <folder>] [--no-pause]
// Stand-alone repair for a damaged or deleted SAMP program folder. Needs administrator rights (Windows asks).
// payload.zip is looked for next to this program, then in C:\ProgramData\SAMP.Repair.
// Exit codes: 0 repaired / nothing to do, 1 failed, 2 not Windows or bad arguments.
return Main2(args);

[SupportedOSPlatform("windows")]
static int Run(string? payload, string? appDir, string logFile)
{
    void Say(string m)
    {
        Console.WriteLine(m);
        try { File.AppendAllText(logFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {m}{Environment.NewLine}"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
    try { return new RepairEngine(Say).Run(new RepairEngine.Options(payload, appDir)); }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.ComponentModel.Win32Exception or InvalidOperationException)
    {
        Say("REPAIR FAILED: " + e.Message);
        return 1;
    }
}

static int Main2(string[] args)
{
    if (!OperatingSystem.IsWindows()) { Console.Error.WriteLine("SAMP.Repair runs on Windows only."); return 2; }

    string? Value(string name) { var i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
    if (args.Contains("--help") || args.Contains("-?")) { Console.WriteLine("SAMP.Repair.exe [--payload <payload.zip>] [--app-dir <folder>] [--no-pause]"); return 0; }

    var log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SAMP.Repair", "repair.log");
    try { Directory.CreateDirectory(Path.GetDirectoryName(log)!); } catch (IOException) { } catch (UnauthorizedAccessException) { }

    var code = Run(Value("--payload"), Value("--app-dir"), log);
    if (!args.Contains("--no-pause") && !Console.IsInputRedirected)
    {
        Console.WriteLine();
        Console.Write("Press any key to close...");
        Console.ReadKey(true);
    }
    return code;
}
