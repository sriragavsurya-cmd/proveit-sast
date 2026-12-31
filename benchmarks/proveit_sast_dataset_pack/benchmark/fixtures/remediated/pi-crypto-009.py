from flask import Flask, request
from werkzeug.security import generate_password_hash
app = Flask(__name__)

@app.post("/legacy-hash")
def legacy_hash():
    password = request.form.get("password", "")
    digest = generate_password_hash(password, method="scrypt")
    return {"digest": digest}
