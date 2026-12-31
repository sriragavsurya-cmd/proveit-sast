from flask import Flask, request
import subprocess
app = Flask(__name__)

@app.get("/convert")
def convert():
    image = request.args.get("image", "")
    result = subprocess.run("convert " + image + " /tmp/out.png", shell=True, capture_output=True)
    return {"returncode": result.returncode}
