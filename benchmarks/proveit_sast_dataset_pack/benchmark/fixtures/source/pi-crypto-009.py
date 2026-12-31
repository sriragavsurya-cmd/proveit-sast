import hashlib
from flask import Flask, request
app = Flask(__name__)

@app.post("/legacy-hash")
def legacy_hash():
    password = request.form.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    return {"digest": digest}
