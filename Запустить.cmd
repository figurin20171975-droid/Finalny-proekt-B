@echo off
rem Master's workshop "Payalnik": starts the portal server (server.py).
rem All Russian messages are printed by server.py itself.
rem Arguments are passed to server.py, for example:
rem   --db :memory: --port 8001 --no-browser
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if not errorlevel 1 (
  py -3 -c "import sys" >nul 2>nul
  if not errorlevel 1 (
    py -3 server.py %*
    goto :eof
  )
)

where python >nul 2>nul
if not errorlevel 1 (
  python -c "import sys" >nul 2>nul
  if not errorlevel 1 (
    python server.py %*
    goto :eof
  )
)

echo Python 3 was not found. Install Python 3 and run this file again.
pause
endlocal
