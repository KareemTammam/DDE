@echo off
cd /d "%~dp0"
echo ==========================================
echo   PII Leak Scanner - Setup and Run
echo ==========================================
echo.
echo Installing requirements (first run may take a minute)...
py -3 -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo Failed to install requirements. Make sure Python is installed.
  pause
  exit /b 1
)
echo.
echo Starting the app...
py -3 -m streamlit run app.py
pause
