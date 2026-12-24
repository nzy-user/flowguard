@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -File "%~dp0setup-gre.ps1"
pause
