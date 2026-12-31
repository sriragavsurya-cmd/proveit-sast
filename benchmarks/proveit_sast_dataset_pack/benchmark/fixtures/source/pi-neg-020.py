import requests
from flask import Flask
app = Flask(__name__)

@app.get("/partner-status-safe")
def partner_status_safe():
    response = requests.get("https://partner.example.test/status", verify=True, timeout=3)
    return {"status": response.status_code}
