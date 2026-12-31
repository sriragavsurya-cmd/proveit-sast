import os
from flask import Flask
app = Flask(__name__)

@app.post("/artifact")
def create_artifact():
    path = "/tmp/proveit-synthetic-artifact.txt"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("synthetic")
    os.chmod(path, 0o777)
    return {"created": True}
