from flask import Flask, request
import requests
app = Flask(__name__)

@app.get("/preview")
def preview():
    target = request.args.get("url", "")
    response = requests.get(target, timeout=3)
    return {"status": response.status_code}
