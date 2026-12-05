@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3 and try again.
  pause
  exit /b 1
)
set "PYTHON=python"

start "AgentShadow Backend" /D "%~dp0backend" cmd /k "%PYTHON% manage.py runserver 127.0.0.1:8000"
start "AgentShadow Frontend" /D "%~dp0frontend" cmd /k "%PYTHON% -m http.server 5173 --bind 127.0.0.1"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:5173/"

endlocal
