from flask import Flask, request
import base64, pickle
app = Flask(__name__)

@app.post("/import")
def import_data():
    blob = base64.b64decode(request.get_data())
    value = pickle.loads(blob)
    return {"type": type(value).__name__}
