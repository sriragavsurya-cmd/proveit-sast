import tempfile
from flask import Flask
app = Flask(__name__)

@app.post("/export")
def export():
    path = tempfile.mktemp(prefix="export-")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("synthetic report")
    return {"created": True}
