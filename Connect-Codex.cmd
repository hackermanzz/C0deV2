@echo off
pushd "%~dp0" || exit /b 1
py -3 -B connect_codex.py --login
if errorlevel 1 pause
popd
