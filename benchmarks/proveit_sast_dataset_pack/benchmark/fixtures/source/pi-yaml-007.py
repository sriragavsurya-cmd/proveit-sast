from flask import Flask, request
import yaml
app = Flask(__name__)

@app.post("/config")
def config():
    data = yaml.load(request.get_data(as_text=True), Loader=yaml.Loader)
    return {"keys": list(data.keys()) if isinstance(data, dict) else []}
