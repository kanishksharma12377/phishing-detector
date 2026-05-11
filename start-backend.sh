#!/bin/bash
# Start the Phishing Detector backend server

cd "$(dirname "$0")"

# Activate virtual environment
source venv/bin/activate

# Set VirusTotal API key in your environment or in backend/.env
# export API_KEY_VIRUSTOTAL="your_virustotal_api_key_here"

# Start Flask server
python backend/app.py
