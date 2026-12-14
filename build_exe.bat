@echo off
cd /d "%~dp0"
echo Building PhishGuard.exe (this takes a minute or two)...
echo.
py -m pip install --user --quiet --disable-pip-version-check pyinstaller keyring
if errorlevel 1 (
  echo Could not install the build tools. Check your internet connection and try again.
  pause
  exit /b 1
)
py -m PyInstaller --noconfirm --clean --onefile --windowed --name PhishGuard --hidden-import keyring.backends.Windows PhishGuardApp.py
if errorlevel 1 (
  echo The build failed. Copy the messages above and send them to Claude.
  pause
  exit /b 1
)
copy /y "START HERE (app).txt" "dist\START HERE.txt" >nul
powershell -NoProfile -Command "Compress-Archive -Force -Path 'dist\PhishGuard.exe','dist\START HERE.txt' -DestinationPath 'dist\PhishGuard-Windows.zip'"
echo.
echo Done! Upload this file to your website:  %~dp0dist\PhishGuard-Windows.zip
explorer "%~dp0dist"
pause
