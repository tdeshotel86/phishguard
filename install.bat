@echo off
cd /d "%~dp0"
echo Installing PhishGuard...
echo.
where py >nul 2>nul
if errorlevel 1 (
  echo Python is not installed yet. Opening the Python download page...
  echo Install Python, tick "Add python.exe to PATH", then double-click install.bat again.
  start "" https://www.python.org/downloads/
  pause
  exit /b 1
)
py -m pip install --user --quiet --disable-pip-version-check keyring
if errorlevel 1 (
  echo Could not install the "keyring" package. Check your internet connection and try again.
  pause
  exit /b 1
)
py -m phishguard.setup_windows install
echo.
echo Done. The PhishGuard window should open now.
timeout /t 5 >nul
