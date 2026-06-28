@echo off
setlocal
title Win10 Privacy Settings Installer

:: Elevate to Administrator if needed
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"

echo.
echo Running Win10 privacy settings script...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Apply-Win10Privacy.ps1" %*

echo.
pause
