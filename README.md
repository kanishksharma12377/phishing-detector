# 🛡️ Phishing Detector

A modern, lightweight web application for analyzing URLs and emails for phishing threats. Uses VirusTotal's comprehensive antivirus engine database (70+ scanners) for accurate threat detection.

## ✨ About This Project

This project provides a simple, clean interface to analyze potential phishing threats:
- **URL Analysis**: Scans URLs against 70+ antivirus engines via the VirusTotal API.
- **Email Analysis**: Detects phishing emails by checking for urgency, threats, generic greetings, and credential requests.
- **Embedded URLs**: Automatically extracts and analyzes URLs hidden within email bodies.
- **Rate Limiting**: Protects against abuse with built-in Flask rate limiting.

## 🚀 Installation & Setup

### Prerequisites

- Python 3.10+
- pip (Python package manager)
- VirusTotal API key (free at [VirusTotal](https://www.virustotal.com/gui/home/upload))

### 1. Clone & Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/phishing-detector.git
cd phishing-detector

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r backend/requirements.txt
```

### 2. Configure API Key

You can set your VirusTotal API key as an environment variable before starting the backend, or put it in a `.env` file in the `backend/` directory:

```env
API_KEY_VIRUSTOTAL=your_virustotal_api_key_here
```

### 3. Run the Application

**Option A: Using startup scripts**
- Windows: `start-backend.bat`
- macOS/Linux: `bash start-backend.sh`

**Option B: Manual startup**
```bash
# Terminal 1 - Start Backend (Flask API on port 5000)
python backend/app.py

# Terminal 2 - Start Frontend (on port 8080)
cd frontend
python -m http.server 8080
```

### 4. Open in Browser

Navigate to: **http://localhost:8080**
