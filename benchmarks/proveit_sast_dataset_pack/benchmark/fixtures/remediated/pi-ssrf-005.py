from flask import Flask, request, abort
from urllib.parse import urlparse
import requests
app = Flask(__name__)
ALLOWED_HOSTS = {"docs.example.test", "status.example.test"}

@app.get("/preview")
def preview():
    target = request.args.get("url", "")
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        abort(400)
    response = requests.get(target, timeout=3, allow_redirects=False)
    return {"status": response.status_code}
