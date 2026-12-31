from flask import Flask, request, redirect, abort
from urllib.parse import urlparse
app = Flask(__name__)

@app.get("/continue")
def continue_to():
    target = request.args.get("next", "/")
    parsed = urlparse(target)
    if parsed.netloc or not target.startswith("/") or target.startswith("//"):
        abort(400)
    return redirect(target)
