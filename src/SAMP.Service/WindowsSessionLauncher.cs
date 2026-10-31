using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SAMP.Service;

/// <summary>
/// A Windows service runs in session 0 and cannot show anything on the desktop, so to show the "device blocked" popup it starts the SAMP app
/// as the user who is signed in at the console (the standard WTSQueryUserToken + CreateProcessAsUser route). The app runs as that user,
/// not as SYSTEM. If nobody is signed in there is nobody to tell and nothing is started.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class WindowsSessionLauncher
{
    private const uint NoSession = 0xFFFFFFFF;
    private const string AppFile = "SAMP.exe";

    /// <summary>True when the app is already running in the console session, and also when no one is signed in (so nothing needs starting).</summary>
    public static bool UiIsRunningInActiveSession()
    {
        var session = WTSGetActiveConsoleSessionId();
        if (session == NoSession) return true;
        var running = false;
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppFile)))
        {
            try { if ((uint)p.SessionId == session) running = true; }
            catch (InvalidOperationException) { /* it exited while we looked */ }
            finally { p.Dispose(); }
        }
        return running;
    }

    /// <summary>Starts the app, minimised to the tray, with the alert payload, in the console user's session.</summary>
    public static bool StartUiInActiveSession(string alertPayload)
    {
        var exe = Path.Combine(AppContext.BaseDirectory, AppFile);
        if (!File.Exists(exe)) return false;
        var session = WTSGetActiveConsoleSessionId();
        if (session == NoSession) return false;
        if (!WTSQueryUserToken(session, out var userToken)) return false;   // nobody signed in (yet)

        IntPtr primary = IntPtr.Zero, env = IntPtr.Zero, cmd = IntPtr.Zero, desktop = IntPtr.Zero;
        try
        {
            if (!DuplicateTokenEx(userToken, MaximumAllowed, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primary)) return false;
            if (!CreateEnvironmentBlock(out env, primary, false)) env = IntPtr.Zero;

            cmd = Marshal.StringToHGlobalUni($"\"{exe}\" --tray --alert {alertPayload}");
            desktop = Marshal.StringToHGlobalUni("winsta0\\default");
            var si = new StartupInfo { cb = (uint)Marshal.SizeOf<StartupInfo>(), lpDesktop = desktop };
            if (!CreateProcessAsUserW(primary, IntPtr.Zero, cmd, IntPtr.Zero, IntPtr.Zero, false, CreateUnicodeEnvironment, env,
                    AppContext.BaseDirectory, ref si, out var pi)) return false;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return true;
        }
        finally
        {
            if (cmd != IntPtr.Zero) Marshal.FreeHGlobal(cmd);
            if (desktop != IntPtr.Zero) Marshal.FreeHGlobal(desktop);
            if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
            if (primary != IntPtr.Zero) CloseHandle(primary);
            CloseHandle(userToken);
        }
    }

    private const uint MaximumAllowed = 0x02000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint CreateUnicodeEnvironment = 0x00000400;

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint cb;
        public IntPtr lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }

    [LibraryImport("kernel32.dll")]
    private static partial uint WTSGetActiveConsoleSessionId();

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQueryUserToken(uint sessionId, out IntPtr token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attributes, int impersonationLevel, int tokenType, out IntPtr newToken);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool inherit);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(IntPtr environment);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessAsUserW(IntPtr token, IntPtr applicationName, IntPtr commandLine, IntPtr processAttributes, IntPtr threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags, IntPtr environment, string currentDirectory, ref StartupInfo startupInfo, out ProcessInformation processInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
