from flask import Flask, request, abort, send_file
from pathlib import Path
app = Flask(__name__)
BASE = Path("/srv/app/uploads").resolve()

@app.get("/download")
def download():
    name = request.args.get("file", "")
    candidate = (BASE / name).resolve()
    if BASE not in candidate.parents and candidate != BASE:
        abort(400)
    if not candidate.is_file():
        abort(404)
    return send_file(candidate)
