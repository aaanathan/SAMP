@echo off
rem SAMP repair launcher: asks for administrator rights, then runs Repair-SAMP.ps1 from this folder.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Repair-SAMP.ps1"
echo.
pause
