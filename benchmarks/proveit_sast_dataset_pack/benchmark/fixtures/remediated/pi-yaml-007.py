from flask import Flask, request, abort
import yaml
app = Flask(__name__)

@app.post("/config")
def config():
    try:
        data = yaml.safe_load(request.get_data(as_text=True))
    except yaml.YAMLError:
        abort(400)
    return {"keys": list(data.keys()) if isinstance(data, dict) else []}
