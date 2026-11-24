@echo off
chcp 65001 >nul
title HongTrail - Log Analysis & Trace Intelligence
if exist "%~dp0HongTrail.exe" (
  start "" "%~dp0HongTrail.exe"
  exit /b
)
cd /d "%~dp0backend"
where python >nul 2>nul
if errorlevel 1 goto NOPY
echo Starting HongTrail LogAnalyzer ... close this window to stop.
python run.py
echo.
echo Program exited.
pause
goto END
:NOPY
echo [X] Python not found in PATH. Please install Python 3.11+ and retry.
pause
:END