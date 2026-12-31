import os
from flask import Flask
app = Flask(__name__)

@app.post("/artifact")
def create_artifact():
    path = "/tmp/proveit-synthetic-artifact.txt"
    old_umask = os.umask(0o077)
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("synthetic")
    finally:
        os.umask(old_umask)
    os.chmod(path, 0o600)
    return {"created": True}
