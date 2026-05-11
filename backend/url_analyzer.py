import os
import requests
import base64
from urllib.parse import urlparse

def analyze_url(url):
    """Analyze URL using VirusTotal API"""
    if not url.startswith(("http://", "https://", "ftp://")):
        url = "https://" + url
    
    api_key = os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("API_KEY_VIRUSTOTAL")
    
    if not api_key:
        return {"score": 0, "risk": "Unknown", "flags": ["No API key configured"], "antivirus": {}, "phishtank": None}
    
    try:
        # VirusTotal API v3
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": api_key}
        
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total_engines = sum(stats.values())
            
            # Calculate score based on detections
            if malicious > 0:
                score = min(100, 50 + (malicious * 5))
                risk = "High"
            elif suspicious > 0:
                score = min(100, 30 + (suspicious * 3))
                risk = "Medium"
            else:
                score = 5
                risk = "Low"
            
            flags = []
            if malicious > 0:
                flags.append(f"VirusTotal: {malicious} engine(s) detected malware")
            if suspicious > 0:
                flags.append(f"VirusTotal: {suspicious} engine(s) flagged as suspicious")
            if total_engines > 0 and malicious == 0 and suspicious == 0:
                flags.append(f"VirusTotal: Clean ({total_engines} engines)")
            
            return {
                "score": min(score, 100),
                "risk": risk,
                "flags": flags,
                "antivirus": stats,
                "phishtank": None
            }
        else:
            return {"score": 0, "risk": "Unknown", "flags": ["API request failed"], "antivirus": {}, "phishtank": None}
    
    except Exception as e:
        return {"score": 0, "risk": "Unknown", "flags": [f"Error: {str(e)}"], "antivirus": {}, "phishtank": None}
