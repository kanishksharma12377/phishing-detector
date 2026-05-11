#!/usr/bin/env python
# app.py - Simplified Flask API

from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from url_analyzer import analyze_url
from email_analyzer import analyze_email_text

app = Flask(__name__)
CORS(app)

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["100 per hour"],
    storage_uri="memory://"
)

@app.route("/api/analyze-url", methods=["POST"])
@limiter.limit("20 per minute")
def analyze_url_endpoint():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field"}), 400
    
    url = data["url"].strip()
    if not url or len(url) > 5000:
        return jsonify({"error": "Invalid URL"}), 400
    
    try:
        result = analyze_url(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500

@app.route("/api/analyze-email", methods=["POST"])
@limiter.limit("20 per minute")
def analyze_email_endpoint():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400
    
    sender_email = data.get("sender", "").strip()
    subject = data.get("subject", "").strip()
    body = data.get("body", "").strip()
    legacy_email = data.get("email", "").strip()
    
    if not body and legacy_email:
        body = legacy_email
    
    if not body and not subject:
        return jsonify({"error": "Email content is empty"}), 400
    
    if len(body) > 50000:
        return jsonify({"error": "Email too long"}), 400
    
    try:
        result = analyze_email_text(sender_email, subject, body)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "phishing-detector"})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
