@echo off
title CyberGuard Dashboard
cd /d "%~dp0"
echo ==========================================
echo       CyberGuard Security Log Analyzer
echo ==========================================
where py >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.10 or newer from python.org first.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Creating local Python environment...
  py -3 -m venv .venv
)
echo Installing or updating dashboard dependencies...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check your internet connection and Python installation.
  pause
  exit /b 1
)
echo Starting CyberGuard. Your browser should open automatically.
".venv\Scripts\python.exe" -m streamlit run app.py
pause
