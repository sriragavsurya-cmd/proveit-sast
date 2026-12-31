from flask import Flask, request
import subprocess
app = Flask(__name__)

@app.get("/convert-safe")
def convert_safe():
    image = request.args.get("image", "")
    result = subprocess.run(["convert", image, "/tmp/out.png"], shell=False, capture_output=True)
    return {"returncode": result.returncode}
