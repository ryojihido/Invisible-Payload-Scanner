@echo off
setlocal
title Invisible Payload Scanner v0.7.0
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-InvisiblePayloadScanner.ps1"
set "scannerExitCode=%errorlevel%"
if not "%scannerExitCode%"=="0" pause
exit /b %scannerExitCode%
