@echo off
setlocal
REM Right-click this file and choose "Run as administrator" to deploy the unified
REM claude-env-shield (v1.3.2) Windows protection standard (does NOT restart Clash
REM and keeps DefaultOutboundAction=Allow so domestic apps & remote control work natively).

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [CES] Administrator privileges are required.
    echo [CES] Please right-click "%~f0" and select "Run as administrator".
    echo.
    pause
    exit /b 1
)

set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%..\.."
set "PYTHONPATH=%REPO_ROOT%\src;%PYTHONPATH%"
set "PY_EXE=python"

if exist "%REPO_ROOT%\.venv\Scripts\python.exe" (
    set "PY_EXE=%REPO_ROOT%\.venv\Scripts\python.exe"
)

echo [CES] Running unified protection setup with: %PY_EXE%
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%replicate-protection.ps1" -PythonExe "%PY_EXE%" %*
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo [CES] Completed successfully. Review the 0-100 doctor report above.
) else (
    echo [CES] Setup exited with code %EXIT_CODE%. Check output above for details.
)
pause
exit /b %EXIT_CODE%
