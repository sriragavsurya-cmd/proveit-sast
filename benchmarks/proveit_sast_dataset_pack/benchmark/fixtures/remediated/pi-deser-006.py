from flask import Flask, request, abort
import json
app = Flask(__name__)

@app.post("/import")
def import_data():
    try:
        value = json.loads(request.get_data(as_text=True))
    except (ValueError, TypeError):
        abort(400)
    return {"type": type(value).__name__}
