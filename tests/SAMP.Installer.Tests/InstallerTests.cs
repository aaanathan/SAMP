using System.Text.RegularExpressions;

namespace SAMP.Tests;

/// <summary>
/// Static checks of installer/SAMP.iss. Inno Setup is Windows-only, so the script itself is never compiled or run in
/// this test suite; these tests only keep it consistent with the rest of the code base.
/// </summary>
public class InnoScriptTests
{
    private static string Read(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, name));
    private readonly string _iss = Read("SAMP.iss");

    [Fact]
    public void App_id_matches_the_uninstall_registry_key_used_to_find_an_existing_install()
    {
        var id = Regex.Match(_iss, @"AppId=\{\{([0-9A-F-]{36})\}").Groups[1].Value;
        Assert.NotEmpty(id);
        Assert.Contains($@"Uninstall\{{{id}}}_is1", _iss);
    }

    [Fact]
    public void Installer_runs_elevated_for_64_bit_windows_10_or_newer()
    {
        Assert.Contains("PrivilegesRequired=admin", _iss);
        Assert.Contains("ArchitecturesInstallIn64BitMode=x64compatible", _iss);
        Assert.Contains("MinVersion=10.0", _iss);
    }

    [Fact]
    public void Npcap_is_bundled_and_started_by_setup_but_only_when_missing_and_never_removed_by_it()
    {
        // Bundled as the official installer, extracted to a temporary folder only when needed (not copied to the install folder).
        Assert.Matches(@"Source: ""\{#NpcapFile\}"";[^\n]*Flags: dontcopy", _iss);
        Assert.Contains("ExtractTemporaryFile('npcap-setup.exe')", _iss);

        // Skipped when already installed; run before the services are created; a silent setup never waits on its window.
        var install = Regex.Match(_iss, @"procedure InstallNpcap;(.|\n)*?\nend;").Value;
        Assert.True(install.IndexOf("NpcapInstalled", StringComparison.Ordinal) < install.IndexOf("ShellExec", StringComparison.Ordinal));
        Assert.Contains("WizardSilent", install);
        Assert.Contains("ewWaitUntilTerminated", install);
        Assert.True(_iss.IndexOf("    InstallNpcap;", StringComparison.Ordinal) < _iss.IndexOf("CreateService(MainService", StringComparison.Ordinal));

        // Other programs (Wireshark, Nmap) may use Npcap, so uninstalling SAMP leaves it alone.
        var uninstall = _iss[_iss.IndexOf("CurUninstallStepChanged", StringComparison.Ordinal)..];
        Assert.DoesNotContain("npcap", uninstall, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_build_only_bundles_an_Npcap_installer_signed_by_Nmap_Software()
    {
        var build = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "build.ps1"));
        Assert.Contains("Get-AuthenticodeSignature", build);
        Assert.Contains("CN=Nmap Software LLC", build);
        Assert.Contains("/DNpcapFile=", build);
    }

    [Fact]
    public void Service_names_match_the_hosts_and_the_partner_supervisors()
    {
        Assert.Contains("MainService = 'SAMPService'", _iss);
        Assert.Contains("MonitorService = 'SAMPMonitor'", _iss);
        Assert.Contains("\"SAMPService\"", Read("ServiceProgram.cs.txt"));
        Assert.Contains("\"SAMPMonitor\"", Read("MonitorProgram.cs.txt"));
        Assert.Contains("SAMP.Service.exe", _iss);
        Assert.Contains("SAMP.Monitor.exe", _iss);
    }

    [Fact]
    public void Services_are_localsystem_auto_start_and_restart_on_every_failure()
    {
        Assert.Contains("obj= LocalSystem", _iss);
        Assert.Contains("start= auto", _iss);
        Assert.Matches(@"failure ' \+ Name \+ ' reset= 86400 actions= restart/5000/restart/5000/restart/5000", _iss);
    }

    [Fact]
    public void The_password_never_travels_on_a_command_line_only_in_a_temporary_file()
    {
        Assert.DoesNotContain("--password ", _iss);
        Assert.Contains("--password-file", _iss);
        Assert.Contains("SaveStringsToUTF8File", _iss);
        Assert.Matches(@"DeleteFile\(PwFile\)", _iss);
    }

    [Fact]
    public void Every_guard_option_the_script_uses_is_implemented_by_the_guard()
    {
        var guard = Read("GuardProgram.cs.txt");
        foreach (var flag in Regex.Matches(_iss, @"'(--[a-z-]+)").Select(m => m.Groups[1].Value).Concat(
                     Regex.Matches(_iss, @"""(--[a-z-]+)").Select(m => m.Groups[1].Value)).Distinct()
                 .Where(f => f != "--tray"))   // --tray is an option of SAMP.exe (start in the tray), not of the guard
            Assert.Contains($"\"{flag}\"", guard);
        foreach (var flag in new[] { "--begin-maintenance", "--password-file", "--restore-policy" })
            Assert.Contains(flag, _iss);
    }

    [Fact]
    public void Exit_code_constants_match_the_guard()
    {
        Assert.Contains("GuardOk = 0;", _iss);
        Assert.Contains("GuardWrong = 1;", _iss);
        Assert.Contains("GuardLocked = 2;", _iss);
        Assert.Contains("GuardUnreachable = 3;", _iss);
    }

    [Fact]
    public void Uninstall_is_aborted_unless_the_service_accepted_the_password_and_policy_is_restored_after_services_stop()
    {
        var init = Section("function InitializeUninstall");
        Assert.Contains("BeginMaintenance(", init);
        Assert.Contains("Result := MaintenanceOpen;", init);
        Assert.Contains("Exit;", init);   // cancelled prompt aborts

        var step = Section("procedure CurUninstallStepChanged");
        Assert.True(step.IndexOf("StopAndRemoveServices", StringComparison.Ordinal) < step.IndexOf("--restore-policy", StringComparison.Ordinal));
        Assert.Contains("usUninstall", step);
    }

    [Fact]
    public void Upgrades_and_reinstalls_of_an_existing_protected_install_require_the_password_too()
    {
        Assert.Contains("PasswordPage", _iss);
        // Protected means: an install exists AND the service that checks the password is still registered.
        Assert.Contains("ProtectedInstall := (Dir <> '') and ServiceInstalled(MainService)", _iss);
        Assert.Matches(@"ShouldSkipPage[\s\S]*not ProtectedInstall", _iss);
        var prepare = Section("function PrepareToInstall");
        Assert.Contains("ServiceInstalled(MainService) and not MaintenanceOpen", prepare);
        Assert.True(prepare.IndexOf("MaintenanceOpen", StringComparison.Ordinal) < prepare.IndexOf("StopAndRemoveServices", StringComparison.Ordinal));
    }

    [Fact]
    public void The_installer_has_no_repair_shortcut_around_the_password()
    {
        Assert.DoesNotContain("RepairMode", _iss);   // repair is a separate tool, not a way to skip the password page
    }

    [Fact]
    public void The_repair_tool_is_installed_to_a_hidden_folder_only_Administrators_and_SYSTEM_can_use()
    {
        Assert.Contains(@"DestDir: ""{commonappdata}\SAMP.Repair""", _iss);
        var lockFolder = Section("procedure LockRepairFolder");
        Assert.Contains("*S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F", lockFolder);   // SYSTEM + Administrators only
        Assert.Contains("/inheritance:r", lockFolder);
        Assert.Contains("+h +s", lockFolder);                                          // hidden + system
        Assert.Contains("unins000.exe", Section("procedure KeepUninstallerCopy"));
        // a password-checked uninstall removes it again
        Assert.Contains(@"RemoveDataFolder(ExpandConstant('{commonappdata}\SAMP.Repair'))", _iss);
    }

    [Fact]
    public void The_repair_script_only_adds_missing_files_and_never_touches_the_data_or_a_running_service()
    {
        var ps = Read("Repair-SAMP.ps1");
        Assert.Contains("(-not (Test-Path -LiteralPath $dest))", ps);       // copies only when the target is missing
        Assert.DoesNotContain("Copy-Item -LiteralPath $_.FullName -Destination $dest -Force", ps);
        Assert.Contains("nothing to repair", ps);                           // a running, intact install is left to the password-protected installer
        Assert.DoesNotContain(@"ProgramData\SAMP\", ps);                    // never names the data folder as a target
        Assert.Contains("IsInRole", ps);                                    // checks for administrator first
        Assert.Contains("{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}", ps);       // same AppId as the installer
    }

    [Fact]
    public void A_removal_that_is_waiting_for_a_restart_is_explained_not_reported_as_a_password_problem()
    {
        var init = Section("function InitializeSetup");
        Assert.Contains("ServicePendingRemoval(MainService)", init);
        Assert.Contains("Restart this PC", init);
        Assert.Contains("DeleteFlag", _iss);
        // pending-removal is checked before any password logic
        Assert.True(init.IndexOf("ServicePendingRemoval", StringComparison.Ordinal) < init.IndexOf("BeginMaintenance", StringComparison.Ordinal));
        // a registered service with no uninstall entry is a half-removed install, and says so
        var prepare = Section("function PrepareToInstall");
        Assert.Contains("if FreshInstall then", prepare);
        Assert.Contains("SAMP.Cleanup.exe", prepare);
    }

    [Fact]
    public void A_failed_upgrade_that_removed_the_service_can_be_retried_and_uninstalled_without_a_password()
    {
        // Otherwise the half-finished install could never be repaired: there is no service left to verify the password.
        var uninstall = Section("function InitializeUninstall");
        Assert.Matches(@"if not ServiceInstalled\(MainService\) then[\s\S]*Result := True;[\s\S]*Exit;", uninstall);
    }

    [Fact]
    public void Silent_runs_can_supply_the_password_by_file_or_parameter()
    {
        Assert.Contains("UNINSTPASSWORDFILE", _iss);
        Assert.Contains("UNINSTPASSWORD", _iss);
        Assert.Contains("WizardSilent", _iss);
        Assert.Contains("UninstallSilent", _iss);
    }

    [Fact]
    public void Services_are_deleted_before_they_are_stopped_so_they_cannot_revive_each_other()
    {
        // "sc config ... start= disabled" is refused by the services' own security descriptor, so deletion does the job:
        // a service marked for deletion cannot be started again.
        var body = Section("procedure StopAndRemoveServices");
        Assert.DoesNotContain("start= disabled", body);
        var delete = body.IndexOf("'delete '", StringComparison.Ordinal);
        var stop = body.IndexOf("'stop '", StringComparison.Ordinal);
        Assert.InRange(delete, 0, stop - 1);
    }

    [Fact]
    public void Leftover_processes_are_ended_so_their_files_are_not_locked()
    {
        var body = Section("procedure StopAndRemoveServices");
        var stop = body.IndexOf("'stop '", StringComparison.Ordinal);
        foreach (var exe in new[] { "SAMP.Monitor.exe", "SAMP.Service.exe", "SAMP.exe" })
        {
            var kill = body.IndexOf($"KillProcess('{exe}')", StringComparison.Ordinal);
            Assert.True(kill > stop, exe);
        }
        Assert.Contains("taskkill.exe", Section("procedure KillProcess"));
    }

    [Fact]
    public void The_it_unlock_secret_is_written_only_after_its_folder_is_locked_down_and_before_the_services_start()
    {
        var body = Section("procedure ProvisionTotpSecret");
        var lockDown = body.IndexOf("icacls.exe", StringComparison.Ordinal);
        var write = body.IndexOf("SaveStringToFile", StringComparison.Ordinal);
        Assert.True(lockDown > 0 && write > lockDown, "the folder must be restricted before the secret is written");
        Assert.Contains("/inheritance:r", body);
        Assert.Contains("*S-1-5-18", body);                                  // SYSTEM
        Assert.Contains("*S-1-5-32-544", body);                              // Administrators
        // if the folder cannot be locked down the routine returns without writing anything
        Assert.Matches(@"icacls[\s\S]*<> 0 then[\s\S]*Exit;[\s\S]*SaveStringToFile", body);

        var step = Section("procedure CurStepChanged");
        Assert.True(step.IndexOf("ProvisionTotpSecret", StringComparison.Ordinal) < step.IndexOf("Sc('start '", StringComparison.Ordinal),
            "the secret must be in place before the service starts and imports it");
    }

    [Fact]
    public void The_it_unlock_secret_is_never_written_to_the_setup_log()
    {
        foreach (var line in _iss.Split('\n').Where(l => l.Contains("Log(", StringComparison.Ordinal)))
            Assert.DoesNotContain("TotpSecretValue", line);
        Assert.DoesNotContain("TotpSecretValue", Section("function RunHidden"));    // RunHidden logs its arguments
    }

    [Fact]
    public void Without_a_secret_the_installer_provisions_nothing()
    {
        Assert.Contains("if TotpSecretValue = '' then Exit;", _iss);
        Assert.Matches(@"#ifndef TotpSecret\s+#define TotpSecret """"", _iss);
    }

    [Fact]
    public void The_build_script_feeds_the_secret_from_the_totp_qr_folder_without_echoing_it()
    {
        var build = File.ReadAllText(Path.Combine(Root(), "installer", "build.ps1"));
        Assert.Contains("TOTP_QR", build);
        Assert.Contains("/DTotpSecret=", build);
        Assert.DoesNotMatch(@"Write-Host[^\n]*\$lines\[0\]", build);              // the key itself is never printed
    }

    [Fact]
    public void The_secret_folder_is_not_tracked_by_git()
    {
        var ignore = File.ReadAllText(Path.Combine(Root(), ".gitignore"));
        Assert.Matches(@"(?m)^TOTP_QR/\s*$", ignore);
    }

    [Fact]
    public void The_app_starts_quietly_in_the_tray_from_two_places_because_the_run_entry_can_be_removed_by_security_software()
    {
        Assert.Matches(@"CurrentVersion\\Run""[\s\S]*ValueData: ""+\{app\}\\SAMP\.exe""+ --tray""", _iss);
        Assert.Matches(@"\{commonstartup\}\\SAMP""; Filename: ""\{app\}\\SAMP\.exe""; Parameters: ""--tray""", _iss);
    }

    private static string Root()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "SAMP.slnx"))) return dir.FullName;
        throw new InvalidOperationException("repository root not found");
    }

    /// <summary>Text from the given routine header to the next top-level routine.</summary>
    private string Section(string header)
    {
        var start = _iss.IndexOf(header, StringComparison.Ordinal);
        Assert.True(start >= 0, header);
        var next = Regex.Match(_iss[(start + header.Length)..], @"\n(function|procedure) ");
        return next.Success ? _iss.Substring(start, header.Length + next.Index) : _iss[start..];
    }
}

public class DefaultCredentialsPackagingTests
{
    private static string Iss => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "SAMP.iss"));

    [Fact]
    public void The_credentials_file_is_never_listed_as_an_installed_file()
    {
        Assert.DoesNotContain("default-credentials", Iss, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"(?im)^\s*Source:.*credential", Iss);
    }

    [Fact]
    public void The_defaults_are_written_only_after_the_folder_is_locked_down()
    {
        var proc = Iss[Iss.IndexOf("procedure ProvisionAdminDefaults", StringComparison.Ordinal)..];
        proc = proc[..proc.IndexOf("procedure CreateService", StringComparison.Ordinal)];
        Assert.True(proc.IndexOf("icacls", StringComparison.Ordinal) < proc.IndexOf("SaveStringToFile", StringComparison.Ordinal));
        Assert.Contains("ProvisionAdminDefaults;", Iss[Iss.IndexOf("procedure CurStepChanged", StringComparison.Ordinal)..]);
    }

    [Fact]
    public void The_file_is_git_ignored()
    {
        var dir = AppContext.BaseDirectory;
        while (dir != null && !File.Exists(Path.Combine(dir, ".gitignore"))) dir = Path.GetDirectoryName(dir);
        Assert.Contains("default-credentials.json", File.ReadAllLines(Path.Combine(dir!, ".gitignore")).Select(l => l.Trim()));
    }
}

public class UninstallDataRemovalTests
{
    private static string Iss => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "SAMP.iss"));

    [Fact]
    public void Uninstall_removes_the_data_folders_so_a_reinstall_starts_clean()
    {
        var step = Iss[Iss.IndexOf("procedure CurUninstallStepChanged", StringComparison.Ordinal)..];
        Assert.Contains("usPostUninstall", step);
        foreach (var folder in new[] { @"{commonappdata}\SAMP'", @"{commonappdata}\SAMP.Anchor'", @"{commonappdata}\SAMP.Provision'" })
            Assert.Contains("RemoveDataFolder(ExpandConstant('" + folder, step);
    }

    [Fact]
    public void An_upgrade_never_removes_data_and_a_fresh_install_clears_leftovers_before_the_services_start()
    {
        var install = Iss[Iss.IndexOf("procedure CurStepChanged", StringComparison.Ordinal)..Iss.IndexOf("procedure CurUninstallStepChanged", StringComparison.Ordinal)];
        var guard = install.IndexOf("if FreshInstall then", StringComparison.Ordinal);
        Assert.True(guard >= 0);
        Assert.True(guard < install.IndexOf("RemoveDataFolder", StringComparison.Ordinal));
        Assert.True(install.LastIndexOf("RemoveDataFolder", StringComparison.Ordinal) < install.IndexOf("CreateService(MainService", StringComparison.Ordinal));
        Assert.True(install.LastIndexOf("RemoveDataFolder", StringComparison.Ordinal) < install.IndexOf("ProvisionAdminDefaults", StringComparison.Ordinal));
        Assert.Contains("FreshInstall := Dir = ''", Iss);
    }
}
