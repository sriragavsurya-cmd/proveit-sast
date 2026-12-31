from flask import Flask
import os
app = Flask(__name__)
SERVICE_TOKEN = os.environ.get("SERVICE_TOKEN", "")

@app.get("/health/dependency")
def dependency_health():
    return {"configured": bool(SERVICE_TOKEN)}
