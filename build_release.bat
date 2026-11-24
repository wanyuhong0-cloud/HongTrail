@echo off
chcp 65001 >nul
cd /d "%~dp0"
python build_release.py
if errorlevel 1 (
  echo Build failed. See messages above.
  pause
  exit /b 1
)
echo Build complete: backend\dist\HongTrail
echo Run backend\dist\HongTrail\HongTrail.exe
if not "%HT_NO_PAUSE%"=="1" pause
