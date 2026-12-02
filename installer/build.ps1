# Builds artifacts\SAMP-Setup-<version>.exe (Inno Setup) on Windows.
# Requires: .NET 8 SDK and Inno Setup 6.4+ (https://jrsoftware.org/isdl.php).
# Usage: .\installer\build.ps1 [-Version 1.4.0] [-Iscc "C:\path\to\ISCC.exe"]
param(
    [string]$Version = "1.4.0",
    [string]$Iscc = "",
    # The shared IT-unlock secret created by tools/TotpQr. Defaults to TOTP_QR\totp-secret.txt in the repository root.
    [string]$TotpSecretFile = ""
)
$ErrorActionPreference = "Stop"
$root    = Resolve-Path (Join-Path $PSScriptRoot "..")
$publish = Join-Path $root "artifacts\publish"

if (-not $Iscc) {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )
    $Iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Iscc -or -not (Test-Path $Iscc)) { throw "ISCC.exe not found. Install Inno Setup 6.4+ or pass -Iscc." }

if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
New-Item -ItemType Directory -Force $publish | Out-Null
foreach ($p in "SAMP.Service","SAMP.Monitor","SAMP.App","SAMP.UninstallGuard") {
    Write-Host "== publish $p"
    dotnet publish (Join-Path $root "src\$p\$p.csproj") -c Release -r win-x64 --self-contained true `
        -p:DebugType=none -p:DebugSymbols=false -o $publish
    if ($LASTEXITCODE) { throw "publish $p failed" }
}

# The repair package: the same files as the installer, zipped, plus the repair tool. The installer drops it into the hidden folder
# C:\ProgramData\SAMP.Repair so a deleted or damaged program folder can be put back without the installer.
$repairPkg = Join-Path $root "artifacts\repair-pkg"
if (Test-Path $repairPkg) { Remove-Item $repairPkg -Recurse -Force }
New-Item -ItemType Directory -Force $repairPkg | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipPath = Join-Path $repairPkg "payload.zip"
[System.IO.Compression.ZipFile]::CreateFromDirectory($publish, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
(Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower() | Set-Content -Path (Join-Path $repairPkg "payload.sha256") -Encoding ascii
Copy-Item (Join-Path $root "installer\repair\Repair-SAMP.ps1") $repairPkg
Copy-Item (Join-Path $root "installer\repair\Repair-SAMP.cmd") $repairPkg
Write-Host ("Repair package: {0:N0} MB" -f ((Get-Item $zipPath).Length / 1MB))

# The stand-alone repair program: one self-contained exe (no .NET, PowerShell or installer needed). It goes into the hidden repair
# folder with the package, and is also left in artifacts\SAMP.Repair together with payload.zip so it can be copied to a broken PC.
$repairExeDir = Join-Path $root "artifacts\SAMP.Repair"
# Empty it instead of deleting the folder: an Explorer or console window left open in it would make the delete fail.
if (Test-Path $repairExeDir) { Get-ChildItem $repairExeDir -Force | Remove-Item -Recurse -Force } else { New-Item -ItemType Directory -Force $repairExeDir | Out-Null }
Write-Host "== publish SAMP.Repair"
dotnet publish (Join-Path $root "src\SAMP.Repair\SAMP.Repair.csproj") -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none -p:DebugSymbols=false -o $repairExeDir
if ($LASTEXITCODE) { throw "publish SAMP.Repair failed" }
Copy-Item (Join-Path $repairExeDir "SAMP.Repair.exe") $repairPkg
foreach ($f in "payload.zip","payload.sha256") { Copy-Item (Join-Path $repairPkg $f) $repairExeDir }
Write-Host ("Stand-alone repair: {0} ({1:N0} MB)" -f (Join-Path $repairExeDir "SAMP.Repair.exe"), ((Get-Item (Join-Path $repairExeDir "SAMP.Repair.exe")).Length / 1MB))

# The forced-removal tool for IT: one self-contained exe, deliberately NOT part of the installer (it skips the uninstall password).
$cleanupDir = Join-Path $root "artifacts\SAMP.Cleanup"
if (Test-Path $cleanupDir) { Get-ChildItem $cleanupDir -Force | Remove-Item -Recurse -Force } else { New-Item -ItemType Directory -Force $cleanupDir | Out-Null }
Write-Host "== publish SAMP.Cleanup"
dotnet publish (Join-Path $root "src\SAMP.Cleanup\SAMP.Cleanup.csproj") -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none -p:DebugSymbols=false -o $cleanupDir
if ($LASTEXITCODE) { throw "publish SAMP.Cleanup failed" }
Write-Host ("Forced removal tool: {0} ({1:N0} MB) - keep it with IT, it is not in the installer." -f (Join-Path $cleanupDir "SAMP.Cleanup.exe"), ((Get-Item (Join-Path $cleanupDir "SAMP.Cleanup.exe")).Length / 1MB))

$isccArgs = @("/DVersion=$Version", "/DPublishDir=$publish", "/DRepairDir=$repairPkg")

# The official Npcap installer (installer\npcap\npcap-*.exe, from https://npcap.com) is bundled when present. It must carry a valid
# signature from Nmap Software LLC, so a replaced or tampered file never gets into the installer.
$npcap = Get-ChildItem (Join-Path $root "installer\npcap") -Filter "npcap-*.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch 'oem' } | Sort-Object Name -Descending | Select-Object -First 1
if ($npcap) {
    $sig = Get-AuthenticodeSignature $npcap.FullName
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "CN=Nmap Software LLC") {
        throw "$($npcap.Name) is not signed by Nmap Software LLC (status $($sig.Status)); refusing to bundle it."
    }
    Write-Host "Bundling $($npcap.Name) (signed by Nmap Software LLC)"
    $isccArgs += "/DNpcapFile=$($npcap.FullName)"
} else {
    Write-Warning "No installer\npcap\npcap-*.exe found: this setup is built WITHOUT Npcap, so packet capture stays off until it is installed by hand."
}
if (-not $TotpSecretFile) { $TotpSecretFile = Join-Path $root "TOTP_QR\totp-secret.txt" }
if (Test-Path $TotpSecretFile) {
    $lines = @(Get-Content $TotpSecretFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith("#") })
    if (-not $lines -or $lines[0] -notmatch '^[A-Za-z2-7]{16,}$') { throw "IT unlock secret file is not a valid Base32 key: $TotpSecretFile" }
    $isccArgs += "/DTotpSecret=$($lines[0].ToUpper())"
    if ($lines.Count -gt 1 -and $lines[1] -match '^\d+$') { $isccArgs += "/DTotpPeriod=$($lines[1])" }
    Write-Host "IT unlock code: the shared secret from $TotpSecretFile is included in this installer (keep the installer protected)."
} else {
    Write-Host "IT unlock code: $TotpSecretFile not found, so this installer does NOT set it up. Run: dotnet run --project tools/TotpQr" -ForegroundColor Yellow
}
$credFile = Join-Path $root "default-credentials.json"
if (Test-Path $credFile) {
    $c = Get-Content $credFile -Raw | ConvertFrom-Json
    foreach ($n in "adminUsername","adminPassword","uninstallPassword") {
        if (-not $c.$n -or "$($c.$n)".StartsWith("CHANGE-ME")) { throw "default-credentials.json: set a real value for '$n'." }
    }
    if ($c.adminPassword -eq $c.uninstallPassword) { throw "default-credentials.json: the admin password and the uninstall password must differ." }
    $p = [ordered]@{
        adminUsername = $c.adminUsername; adminDisplayName = "$($c.adminDisplayName)"; adminPassword = $c.adminPassword
        uninstallPassword = $c.uninstallPassword; requireAdminPasswordChange = ($c.requireAdminPasswordChange -ne $false)
    }
    # An optional second Admin for IT: it_adminUsername and it_adminPassword go together (it_adminDisplayName is optional).
    $hasItUser = [bool]$c.it_adminUsername; $hasItPassword = [bool]$c.it_adminPassword
    if ($hasItUser -ne $hasItPassword) { throw "default-credentials.json: set both 'it_adminUsername' and 'it_adminPassword', or neither." }
    if ($hasItUser) {
        if ("$($c.it_adminPassword)".StartsWith("CHANGE-ME")) { throw "default-credentials.json: set a real value for 'it_adminPassword'." }
        if ($c.it_adminUsername -ieq $c.adminUsername) { throw "default-credentials.json: 'it_adminUsername' must differ from 'adminUsername'." }
        if ($c.it_adminPassword -ceq $c.adminPassword -or $c.it_adminPassword -ceq $c.uninstallPassword) { throw "default-credentials.json: the IT admin password must differ from the admin and uninstall passwords." }
        $p.itAdminUsername = $c.it_adminUsername; $p.itAdminDisplayName = "$($c.it_adminDisplayName)"; $p.itAdminPassword = $c.it_adminPassword
    }
    $payload = [pscustomobject]$p | ConvertTo-Json -Compress
    $isccArgs += "/DAdminProvision=$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload)))"
    $who = if ($hasItUser) { "Admin '$($c.adminUsername)', IT Admin '$($c.it_adminUsername)'" } else { "first Admin '$($c.adminUsername)'" }
    Write-Host "Default credentials: $who and the uninstall password are built into this installer (keep the installer protected). The JSON file itself is not shipped."
} else {
    Write-Host "Default credentials: default-credentials.json not found, so the installed app will show the setup screen. Copy default-credentials.example.json to create it." -ForegroundColor Yellow
}
& $Iscc @isccArgs (Join-Path $root "installer\SAMP.iss")
if ($LASTEXITCODE) { throw "ISCC failed" }
Write-Host "Built $(Join-Path $root "artifacts\SAMP-Setup-$Version.exe")"
