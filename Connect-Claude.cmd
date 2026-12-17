@echo off
pushd "%~dp0" || exit /b 1
py -3 -B connect_claude.py --login
if errorlevel 1 pause
popd
