from flask import Flask, request
import os
app = Flask(__name__)

@app.get("/download")
def download():
    name = request.args.get("file", "")
    path = os.path.join("/srv/app/uploads", name)
    with open(path, "rb") as handle:
        return handle.read()
