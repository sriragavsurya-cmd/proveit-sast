import requests
from flask import Flask
app = Flask(__name__)

@app.get("/partner-status")
def partner_status():
    response = requests.get("https://partner.example.test/status", verify=False, timeout=3)
    return {"status": response.status_code}
