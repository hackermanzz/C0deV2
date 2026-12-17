@echo off
rem One-time setup for Studio's Connect buttons. Double-click this file. Pass -Remove to uninstall.
pushd "%~dp0" || exit /b 1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Connector-Setup.ps1" %*
if errorlevel 1 (
    pause
) else (
    timeout /t 6
)
popd
