@echo off
cd /d "%~dp0"
if exist "D:\anaconda\python.exe" (
  "D:\anaconda\python.exe" app.py
) else (
  python app.py
)
pause
