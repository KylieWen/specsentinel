@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10+ is required. Install Python and try again.
  pause
  exit /b 1
)
python run.py --port 8765 --open
