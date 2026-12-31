from flask import Flask, request, redirect
app = Flask(__name__)

@app.get("/continue")
def continue_to():
    return redirect(request.args.get("next", "/"))
