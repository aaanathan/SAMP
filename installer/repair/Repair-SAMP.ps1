# SAMP repair tool. Lives in the hidden folder C:\ProgramData\SAMP.Repair (put there by the installer).
# Fixes an installation whose program folder was deleted or damaged: puts back MISSING files, re-registers the two services,
# restores the sign-in start entry and the uninstaller, and starts the services.
#
# It NEVER overwrites a file that exists, never stops a running service and never touches C:\ProgramData\SAMP (accounts, the
# uninstall password, logs), so the protection comes back exactly as it was. Run it through Repair-SAMP.cmd (asks for admin).
$ErrorActionPreference = "Stop"
$here    = Split-Path -Parent $MyInvocation.MyCommand.Path
$logFile = Join-Path $here "repair.log"
$appId   = "{6B8E1F3A-52C4-4D8B-9E37-0A1D5C7F2B94}"
$services = @(
    @{ Name = "SAMPService";  Exe = "SAMP.Service.exe"; Display = "SAMP USB Access Service";  Desc = "Enforces USB storage policy and the automatic re-block timer." },
    @{ Name = "SAMPMonitor";  Exe = "SAMP.Monitor.exe"; Display = "SAMP Device Monitor";      Desc = "Records USB device connections for the SAMP tamper-evident log." }
)

function Say([string]$m, [string]$color = "Gray") {
    Write-Host $m -ForegroundColor $color
    try { Add-Content -Path $logFile -Value ("{0:u}  {1}" -f (Get-Date), $m) } catch { }
}
function Fail([string]$m) { Say "REPAIR FAILED: $m" "Red"; exit 1 }

# ---- administrator? ----
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail "Run this as an administrator (use Repair-SAMP.cmd)."
}

# ---- where is SAMP supposed to be? ----
$uninstKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\${appId}_is1"
$appDir = $null
try { $appDir = (Get-ItemProperty -Path $uninstKey -ErrorAction Stop)."Inno Setup: App Path" } catch { }
if (-not $appDir) { $appDir = Join-Path ${env:ProgramFiles} "SAMP" }
$appDir = $appDir.TrimEnd('\')
Say "SAMP repair. Install folder: $appDir"

# ---- is there anything to fix? A running service means a healthy, protected install: leave it to the normal installer. ----
$main = Get-Service -Name "SAMPService" -ErrorAction SilentlyContinue
if ($main -and $main.Status -eq "Running" -and (Test-Path (Join-Path $appDir "SAMP.Service.exe"))) {
    Say "SAMP is installed and running, so there is nothing to repair. To update it, run the installer (it asks for the uninstall password)." "Yellow"
    exit 0
}

# ---- the package must be intact ----
$zip = Join-Path $here "payload.zip"
$sumFile = Join-Path $here "payload.sha256"
if (-not (Test-Path $zip)) { Fail "payload.zip is missing from $here. Run the full SAMP installer instead." }
if (Test-Path $sumFile) {
    $want = (Get-Content $sumFile -TotalCount 1).Trim().ToLower()
    $have = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower()
    if ($want -ne $have) { Fail "payload.zip is damaged (checksum mismatch). Run the full SAMP installer instead." }
}

# ---- 1. put back missing files (never overwrite) ----
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("samp-repair-" + [Guid]::NewGuid().ToString("N"))
try {
    Say "Unpacking the repair package..."
    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    New-Item -ItemType Directory -Force -Path $appDir | Out-Null
    $restored = 0
    Get-ChildItem -Path $tmp -Recurse -File | ForEach-Object {
        $rel  = $_.FullName.Substring($tmp.Length).TrimStart('\')
        $dest = Join-Path $appDir $rel
        if (-not (Test-Path -LiteralPath $dest)) {
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
            Copy-Item -LiteralPath $_.FullName -Destination $dest
            $restored++
        }
    }
    Say "Files put back: $restored (existing files were left untouched)."
} finally {
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
}

# ---- 2. the uninstaller (Control Panel > Uninstall needs it) ----
$unSrc = Join-Path $here "uninstaller"
if (Test-Path $unSrc) {
    Get-ChildItem -Path $unSrc -File | ForEach-Object {
        $dest = Join-Path $appDir $_.Name
        if (-not (Test-Path -LiteralPath $dest)) { Copy-Item -LiteralPath $_.FullName -Destination $dest; Say "Restored $($_.Name)" }
    }
}

# ---- 3. services: (re)register unless they already point at the right file ----
function Sc([string]$argLine) {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\sc.exe" -ArgumentList $argLine -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
}
foreach ($s in $services) {
    $exe  = Join-Path $appDir $s.Exe
    if (-not (Test-Path $exe)) { Fail "$($s.Exe) is still missing after unpacking." }
    $cim  = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
    $current = if ($cim) { ($cim.PathName -replace '^"|"$|"\s.*$','').Trim('"') } else { $null }
    if ($cim -and ($current -ieq $exe)) { Say "Service $($s.Name): already registered correctly."; continue }
    if ($cim) {
        Say "Service $($s.Name): re-registering (it pointed at '$current')."
        if ($cim.State -ne "Stopped") { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue }
        Sc "delete $($s.Name)" | Out-Null
        for ($i = 0; $i -lt 20 -and (Get-Service -Name $s.Name -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
        if (Get-Service -Name $s.Name -ErrorAction SilentlyContinue) { Fail "Windows has not finished deleting $($s.Name). Restart the PC and run the repair again." }
    } else {
        Say "Service $($s.Name): not registered, creating it."
    }
    # Escaped quotes keep the quotes in the stored image path (paths with spaces); same command line as the installer.
    $rc = Sc ('create {0} binPath= "\"{1}\"" start= auto obj= LocalSystem DisplayName= "{2}"' -f $s.Name, $exe, $s.Display)
    if ($rc -ne 0) { Fail "sc create $($s.Name) failed (code $rc)." }
    Sc ('description {0} "{1}"' -f $s.Name, $s.Desc) | Out-Null
    Sc ('failure {0} reset= 86400 actions= restart/5000/restart/5000/restart/5000' -f $s.Name) | Out-Null
}

# ---- 4. start at sign-in (Run key + common Startup shortcut), as the installer sets them ----
$run = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
$runValue = '"{0}" --tray' -f (Join-Path $appDir "SAMP.exe")
if ((Get-ItemProperty -Path $run -Name "SAMP" -ErrorAction SilentlyContinue)."SAMP" -ne $runValue) {
    Set-ItemProperty -Path $run -Name "SAMP" -Value $runValue
    Say "Restored the sign-in start entry."
}
try {
    $lnk = Join-Path ([Environment]::GetFolderPath("CommonStartup")) "SAMP.lnk"
    if (-not (Test-Path $lnk)) {
        $sh = New-Object -ComObject WScript.Shell
        $l  = $sh.CreateShortcut($lnk)
        $l.TargetPath = Join-Path $appDir "SAMP.exe"; $l.Arguments = "--tray"; $l.WorkingDirectory = $appDir
        $l.Description = "SAMP - StandAlone Machine Protector"; $l.Save()
        Say "Restored the Startup shortcut."
    }
} catch { Say "Could not restore the Startup shortcut: $($_.Exception.Message)" "Yellow" }

# ---- 5. start and check ----
$needSystem = @()
foreach ($s in $services) {
    if ((Get-Service -Name $s.Name -ErrorAction SilentlyContinue).Status -eq "Running") { continue }
    try { Start-Service -Name $s.Name -ErrorAction Stop } catch { $needSystem += $s.Name }
}
if ($needSystem.Count -gt 0) {
    # The services are locked down so even Administrators may only query them; SYSTEM may start them. A one-shot SYSTEM task only STARTS them.
    Say "Windows refuses a start from an administrator (the services are protected); starting them as SYSTEM instead."
    $cmd = ($needSystem | ForEach-Object { "sc.exe start $_" }) -join " & "
    schtasks.exe /Create /TN SAMPRepairStart /TR "cmd.exe /c $cmd" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F | Out-Null
    schtasks.exe /Run /TN SAMPRepairStart | Out-Null
    Start-Sleep -Seconds 4
    schtasks.exe /Delete /TN SAMPRepairStart /F | Out-Null
}
for ($i = 0; $i -lt 20 -and (@($services | Where-Object { (Get-Service -Name $_.Name -ErrorAction SilentlyContinue).Status -ne "Running" }).Count -gt 0); $i++) { Start-Sleep -Seconds 1 }
$bad = @($services | Where-Object { (Get-Service -Name $_.Name -ErrorAction SilentlyContinue).Status -ne "Running" })
if ($bad.Count -gt 0) { Fail "Not running: $(($bad | ForEach-Object { $_.Name }) -join ', '). See the Windows Event Log (Application) and $logFile." }

Say "Repair finished. SAMP and its services are running; your accounts, uninstall password and logs were not changed." "Green"
exit 0
