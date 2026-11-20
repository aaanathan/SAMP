using System.Runtime.InteropServices;

namespace SAMP.Core;

/// <summary>
/// Gives memory back to Windows. A long-running background process otherwise keeps the pages it touched while starting up
/// (JIT, WMI, SQLite) in its working set for ever. Call it when idle; it is rate-limited so it cannot become a load of its own.
/// </summary>
public static class MemoryTrim
{
    private static readonly TimeSpan MinGap = TimeSpan.FromMinutes(2);
    private static DateTime _last = DateTime.MinValue;

    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("psapi.dll")] private static extern bool EmptyWorkingSet(IntPtr process);

    /// <returns>True when a trim was done (false when it was too soon or not on Windows).</returns>
    public static bool TryTrim(bool force = false)
    {
        if (!OperatingSystem.IsWindows()) return false;
        var now = DateTime.UtcNow;
        if (!force && now - _last < MinGap) return false;
        _last = now;
        try
        {
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            EmptyWorkingSet(GetCurrentProcess());
            return true;
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { return false; }
    }
}
