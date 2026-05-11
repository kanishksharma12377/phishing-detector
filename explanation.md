# Backend Code Explanation

This document explains every import and function used in the Python backend of the Phishing Detector.

## `app.py`
This is the main entry point for the Flask web application. It handles routing, rate limiting, and API requests.

### Imports
- **`Flask, request, jsonify` (from `flask`)**: `Flask` is the core web framework. `request` is used to read incoming JSON payloads from the frontend. `jsonify` converts Python dictionaries into JSON responses.
- **`CORS` (from `flask_cors`)**: Enables Cross-Origin Resource Sharing, allowing the frontend running on a different port (8080) to communicate with the backend (5000).
- **`Limiter` (from `flask_limiter`)** and **`get_remote_address` (from `flask_limiter.util`)**: Used to implement rate limiting based on the user's IP address to prevent API spam.
- **`analyze_url` (from `url_analyzer`)**: Imports our custom logic for URL checking.
- **`analyze_email_text` (from `email_analyzer`)**: Imports our custom logic for email content checking.

### Functions
- **`analyze_url_endpoint()`**: Handles `POST` requests to `/api/analyze-url`. It extracts the URL from the incoming JSON, validates it (checking for emptiness and length), and passes it to `analyze_url()`. Returns the results or a 500 error on failure. Limited to 20 requests per minute.
- **`analyze_email_endpoint()`**: Handles `POST` requests to `/api/analyze-email`. Extracts sender, subject, and body from the request. Validates that the content is not empty and not excessively long. Passes the data to `analyze_email_text()` and returns the risk assessment. Limited to 20 requests per minute.
- **`health()`**: Handles `GET` requests to `/api/health`. A simple health-check endpoint that returns a status message confirming the backend is running.

---

## `url_analyzer.py`
This file is responsible for communicating with the VirusTotal API to determine if a URL is malicious.

### Imports
- **`os`**: Used to access system environment variables (specifically to read the VirusTotal API key).
- **`requests`**: A library used to make HTTP GET requests to the external VirusTotal API.
- **`base64`**: Used to encode the URL into base64 format, which is a requirement for the VirusTotal v3 API.
- **`urlparse` (from `urllib.parse`)**: A utility for breaking down URLs into components (scheme, domain, path).

### Functions
- **`analyze_url(url)`**: This function performs the core URL analysis:
  1. Ensures the URL starts with a valid scheme (`http://` or `https://`).
  2. Fetches the API key from environment variables.
  3. Encodes the URL into a base64 string (`url_id`) safely formatted for VirusTotal.
  4. Makes a request to `https://www.virustotal.com/api/v3/urls/{url_id}` with the API key in the headers.
  5. Parses the JSON response to count how many antivirus engines flagged the URL as `malicious` or `suspicious`.
  6. Calculates a risk score (0-100) based on those detection counts.
  7. Returns a dictionary containing the score, risk level (Low, Medium, High), specific flags, and the raw engine results.

---

## `email_analyzer.py`
This file contains the logic for heuristically detecting phishing traits in raw email text.

### Imports
- **`re`**: The standard Regular Expressions module, used to find and extract all URLs embedded within the email body.
- **`analyze_url` (from `url_analyzer`)**: Reused here so that any embedded URLs found in the email can be automatically scanned through VirusTotal.

### Functions
- **`analyze_email_text(sender_email, subject, body, full_email)`**: This function performs the core email analysis:
  1. Combines the subject and body into a single lowercase text string for analysis.
  2. Uses regex (`re.findall(r'https?://\S+|www\.\S+', body)`) to find all web links in the text.
  3. Checks the text against predefined keyword lists for phishing indicators:
     - **Generic greetings** (e.g., "dear customer", "dear user").
     - **Urgency language** (e.g., "urgent", "immediately").
     - **Credential requests** (e.g., "verify account", "confirm password").
     - **Threats** (e.g., "suspended", "locked").
  4. Adds points to the risk score for every indicator found.
  5. Iterates through the extracted embedded URLs and calls `analyze_url()` on them. If an embedded URL is malicious (score >= 60), it heavily penalizes the email's risk score.
  6. Caps the score at 100 and assigns a risk classification (Low, Medium, High, Critical).
  7. Returns a dictionary with the score, risk, flags, and the details of the embedded URL analysis.
