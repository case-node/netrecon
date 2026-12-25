@echo off
setlocal
cd /d "%~dp0"

set "PY=python"
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"

echo.
echo  NETRECON // Starting Web Dashboard (LAN-accessible on port 8080)
echo  Open http://localhost:8080 on this PC, or http://^<your-LAN-IP^>:8080 on a phone/tablet.
echo.

"%PY%" netrecon.py --web --web-host 0.0.0.0 --web-port 8080 %*
endlocal
