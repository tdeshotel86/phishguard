@echo off
cd /d "%~dp0"
echo Removing PhishGuard...
echo.
py -m phishguard.setup_windows uninstall
echo.
pause
