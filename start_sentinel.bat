
@echo off
title SENTINEL - One Click Launcher
cd /d "%~dp0"

set "PATH=%USERPROFILE%\.local\bin;%PATH%"

echo ========================================
echo       SENTINEL SECURITY SYSTEM
echo ========================================

echo.
echo [1/3] Checking Tools Server...
netstat -ano | findstr /C:":8100 " >nul
if errorlevel 1 (
    echo Starting Tools Server...
    start "Sentinel Tools Server" cmd /k "cd /d %~dp0 && uv run sentinel tools"
    timeout /t 15 /nobreak >nul
) else (
    echo Tools Server is already running.
)

echo.
echo [2/3] Checking Security Broker...
netstat -ano | findstr /C:":8200 " >nul
if errorlevel 1 (
    echo Starting Security Broker...
    start "Sentinel Broker" cmd /k "cd /d %~dp0 && uv run sentinel broker --module mybroker.policy"
    timeout /t 5 /nobreak >nul
) else (
    echo Security Broker is already running.
)

echo.
echo [3/3] Checking Dashboard...
netstat -ano | findstr /C:":8501 " >nul
if errorlevel 1 (
    echo Starting Dashboard...
    start "Sentinel Dashboard" cmd /k "cd /d %~dp0 && uv run streamlit run dashboard\app.py --server.port 8501"
) else (
    echo Dashboard is already running.
)

echo.
echo ========================================
echo SENTINEL STARTUP CHECK COMPLETE
echo Dashboard: http://localhost:8501
echo ========================================
pause
