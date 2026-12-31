from flask import Flask, request
from markupsafe import Markup
app = Flask(__name__)

@app.get("/hello")
def hello():
    name = request.args.get("name", "guest")
    return Markup("<h1>Hello " + name + "</h1>")
