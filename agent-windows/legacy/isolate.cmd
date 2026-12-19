@echo off
PowerShell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0isolate.ps1"
exit /b %ERRORLEVEL%