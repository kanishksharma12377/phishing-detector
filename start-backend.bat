@echo off
REM Start the Phishing Detector backend server

cd /d "%~dp0"

REM Activate virtual environment
call venv\Scripts\activate.bat

REM Set VirusTotal API key in your environment or in backend/.env
REM set API_KEY_VIRUSTOTAL=your_virustotal_api_key_here

REM Start Flask server
python backend\app.py
