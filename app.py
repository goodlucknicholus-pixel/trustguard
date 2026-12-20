import hashlib
import json
import os
import re
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder=".", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 4096

URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
CACHE_SECONDS = 300
RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 12
cache = {}
requests_by_ip = {}

def normalize_url(value):
    if not isinstance(value, str):
        raise ValueError("URL must be text.")
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter a URL between 1 and 2048 characters.")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("The URL contains invalid control characters.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", value):
        value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https addresses are supported.")
    if not parts.hostname or "." not in parts.hostname:
        raise ValueError("Enter a public website hostname.")
    if parts.username or parts.password:
        raise ValueError("URLs containing embedded usernames or passwords are not accepted.")
    hostname = parts.hostname.lower()
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Local addresses cannot be scanned.")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError("The URL contains an invalid port.")
    return value

def rate_allowed(ip):
    now = time.time()
    recent = [t for t in requests_by_ip.get(ip, []) if now - t < RATE_WINDOW_SECONDS]
    if len(recent) >= RATE_LIMIT:
        requests_by_ip[ip] = recent
        return False
    recent.append(now)
    requests_by_ip[ip] = recent
    return True

def urlhaus_lookup(url, auth_key):
    payload = urlencode({"url": url}).encode("ascii")
    req = Request(
        URLHAUS_ENDPOINT,
        data=payload,
        headers={
            "Auth-Key": auth_key,
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "TrustGuard/2.0"
        },
        method="POST"
    )
    with urlopen(req, timeout=12) as response:
        data = json.loads(response.read(131072).decode("utf-8"))

    status = data.get("query_status")
    if status == "ok":
        return {
            "status": "listed",
            "provider": "URLhaus",
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "date_added": data.get("date_added"),
            "tags": data.get("tags") if isinstance(data.get("tags"), list) else []
        }
    if status == "no_results":
        return {"status": "not_listed", "provider": "URLhaus"}
    return {
        "status": "unknown",
        "provider": "URLhaus",
        "message": "The provider returned no decisive result."
    }

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") else "public, max-age=300"
    return response

@app.get("/")
def home():
    return send_from_directory(".", "index.html")

@app.get("/api/health")
def health():
    return jsonify({
        "ok": True,
        "configured": bool(os.environ.get("URLHAUS_AUTH_KEY", "").strip())
    })

@app.post("/api/scan")
def scan():
    # The URL is passed to URLhaus as data; TrustGuard never fetches the submitted website.
    ip = request.headers.get("CF-Connecting-IP") or request.remote_addr or "unknown"
    if not rate_allowed(ip):
        return jsonify(error="Too many scans from this connection. Wait a minute and try again."), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send a JSON object containing a URL."), 400
    try:
        url = normalize_url(data.get("url"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    auth_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return jsonify(error="The scanner is not configured yet. The site owner must add the URLhaus API key."), 503

    key = hashlib.sha256(url.encode("utf-8")).hexdigest()
    entry = cache.get(key)
    if entry and time.time() - entry[0] < CACHE_SECONDS:
        return jsonify(entry[1])

    try:
        result = urlhaus_lookup(url, auth_key)
        cache[key] = (time.time(), result)
        return jsonify(result)
    except HTTPError as exc:
        app.logger.warning("URLhaus provider returned HTTP %s", exc.code)
        return jsonify(error="The threat-intelligence provider could not complete the lookup. Try again later."), 502
    except (URLError, TimeoutError):
        return jsonify(error="Could not reach the threat-intelligence provider. Try again later."), 502
    except (json.JSONDecodeError, UnicodeDecodeError):
        return jsonify(error="The threat-intelligence provider returned an unreadable response."), 502
    except Exception:
        app.logger.exception("Unexpected scanner error")
        return jsonify(error="The scanner encountered an unexpected error."), 500

@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Request is too large."), 413

if __name__ == "__main__":
    # Local development only. Render runs Gunicorn using the PORT environment variable.
    app.run(host="127.0.0.1", port=8765, debug=False)
