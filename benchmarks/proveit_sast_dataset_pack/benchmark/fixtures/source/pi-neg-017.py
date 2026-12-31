from flask import Flask, request
from markupsafe import escape
app = Flask(__name__)

@app.get("/hello-safe")
def hello_safe():
    name = request.args.get("name", "guest")
    return "<h1>Hello " + str(escape(name)) + "</h1>"
