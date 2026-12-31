from flask import Flask, request, abort
from pathlib import Path
app = Flask(__name__)
BASE = Path("/srv/app/uploads").resolve()

@app.get("/download-safe")
def download_safe():
    candidate = (BASE / request.args.get("file", "")).resolve()
    if BASE not in candidate.parents and candidate != BASE:
        abort(400)
    if not candidate.is_file():
        abort(404)
    return {"filename": candidate.name}
