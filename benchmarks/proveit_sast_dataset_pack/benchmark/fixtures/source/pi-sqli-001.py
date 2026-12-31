from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.get("/lookup")
def lookup():
    account_id = request.args.get("account_id", "")
    query = "SELECT id, name FROM accounts WHERE id = " + account_id
    conn = sqlite3.connect("/tmp/demo.db")
    rows = conn.execute(query).fetchall()
    return {"rows": rows}
