@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "NEMESIIS_PS1=%SCRIPT_DIR%NemesIIS-Triage.ps1"

if not exist "%NEMESIIS_PS1%" (
    echo [ERROR] Cannot find "%NEMESIIS_PS1%"
    pause
    exit /b 1
)

:: Check for Administrator privileges; self-elevate safely via env var (prevents path injection)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-STA','-WindowStyle','Hidden','-File',$env:NEMESIIS_PS1) -Verb RunAs"
    exit /b
)

start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%NEMESIIS_PS1%"
exit /b
