import re
from url_analyzer import analyze_url

def analyze_email_text(sender_email="", subject="", body="", full_email=None):
    if full_email and not body:
        body = full_email
    
    if not body and not subject:
        return {"error": "No email content"}
    
    score = 0
    flags = []
    full_text = (f"{subject} {body}").lower() if subject else body.lower()
    
    # Extract URLs
    urls = re.findall(r'https?://\S+|www\.\S+', body)
    
    # Check for generic greeting
    if any(g in full_text for g in ["dear customer", "dear user", "dear valued"]):
        score += 15
        flags.append("Generic greeting")
    
    # Check for urgency
    if any(w in full_text for w in ["urgent", "immediately", "suspended", "locked"]):
        score += 20
        flags.append("Urgency language")
    
    # Check for credential requests
    if any(p in full_text for p in ["verify", "confirm password", "verify account", "update payment"]):
        score += 25
        flags.append("Requests sensitive info")
    
    # Check for threats
    if any(t in full_text for t in ["suspended", "locked", "closed", "unauthorized"]):
        score += 20
        flags.append("Threats detected")
    
    # Analyze URLs in email
    embedded_urls = []
    for url in urls:
        try:
            result = analyze_url(url)
            embedded_urls.append(result)
            if result["score"] >= 60:
                score += 20
                flags.append("High-risk URL found")
        except:
            pass
    
    score = min(score, 100)
    risk = "CRITICAL" if score >= 75 else "HIGH" if score >= 60 else "MEDIUM" if score >= 40 else "LOW"
    
    return {
        "score": score,
        "risk": risk,
        "flags": flags,
        "indicators": flags,
        "embedded_urls": embedded_urls,
        "confidence": min(len(flags) * 15, 95)
    }
