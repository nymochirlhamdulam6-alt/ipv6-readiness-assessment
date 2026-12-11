@echo off
rem IPv6 Readiness - double-click to open the GUI (no PowerShell needed).
rem The server runs in the background without a window; stop it with the power button in the GUI.
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher "py" was not found.
  echo Install Python 3.12 from https://www.python.org/downloads/ and run this file again.
  pause
  exit /b 1
)

py -3.12 -c "import yaml, openpyxl" >nul 2>nul
if errorlevel 1 (
  echo First start: installing the required packages pyyaml and openpyxl ...
  py -3.12 -m pip install --user pyyaml openpyxl
  if errorlevel 1 (
    echo Package installation failed - see the messages above.
    pause
    exit /b 1
  )
)

start "" pyw -3.12 "%~dp0server.py" --open
