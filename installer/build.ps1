# Builds artifacts\SAMP-Setup-<version>.exe (Inno Setup) on Windows.
# Requires: .NET 8 SDK and Inno Setup 6.4+ (https://jrsoftware.org/isdl.php).
# Usage: .\installer\build.ps1 [-Version 1.0.0] [-Iscc "C:\path\to\ISCC.exe"]
param(
    [string]$Version = "1.0.0",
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

$isccArgs = @("/DVersion=$Version", "/DPublishDir=$publish")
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
    $payload = [pscustomobject]@{
        adminUsername = $c.adminUsername; adminDisplayName = "$($c.adminDisplayName)"; adminPassword = $c.adminPassword
        uninstallPassword = $c.uninstallPassword; requireAdminPasswordChange = ($c.requireAdminPasswordChange -ne $false)
    } | ConvertTo-Json -Compress
    $isccArgs += "/DAdminProvision=$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload)))"
    Write-Host "Default credentials: first Admin '$($c.adminUsername)' and the uninstall password are built into this installer (keep the installer protected). The JSON file itself is not shipped."
} else {
    Write-Host "Default credentials: default-credentials.json not found, so the installed app will show the setup screen. Copy default-credentials.example.json to create it." -ForegroundColor Yellow
}
& $Iscc @isccArgs (Join-Path $root "installer\SAMP.iss")
if ($LASTEXITCODE) { throw "ISCC failed" }
Write-Host "Built $(Join-Path $root "artifacts\SAMP-Setup-$Version.exe")"
