import tempfile
from flask import Flask
app = Flask(__name__)

@app.post("/export")
def export():
    with tempfile.NamedTemporaryFile(prefix="export-", mode="w", encoding="utf-8", delete=True) as handle:
        handle.write("synthetic report")
        handle.flush()
    return {"created": True}
