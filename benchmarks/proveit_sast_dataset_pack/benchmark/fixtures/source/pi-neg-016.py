from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.get("/lookup-safe")
def lookup_safe():
    account_id = request.args.get("account_id", "")
    conn = sqlite3.connect("/tmp/demo.db")
    rows = conn.execute("SELECT id FROM accounts WHERE id = ?", (account_id,)).fetchall()
    return {"rows": rows}
