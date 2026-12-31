from flask import Flask
app = Flask(__name__)
SERVICE_TOKEN = "SYNTHETIC_DO_NOT_USE_7f3a9c2e"

@app.get("/health/dependency")
def dependency_health():
    return {"configured": bool(SERVICE_TOKEN)}
