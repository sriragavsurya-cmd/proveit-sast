"""Golden-path fixture app: minimal Flask app with SQL injection via string concatenation.

This is the ONE target application this task supports. It contains a deliberately
vulnerable endpoint that builds a SQL query by concatenating user input, which
is then executed against a SQLite database.

Scope note: This fixture is intentionally narrow. It demonstrates one CWE class
(CWE-89 SQL injection) on one pattern (string concatenation in a Flask route).
Generalizing to arbitrary codebases is explicitly out of scope.
"""

from flask import Flask, request
import sqlite3

app = Flask(__name__)


def get_db():
    """Get a SQLite connection to the test database."""
    conn = sqlite3.connect("/tmp/golden-path-test.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/search")
def search():
    """Vulnerable endpoint: builds SQL query via string concatenation.

    The `q` parameter from the request is concatenated directly into a SQL
    query string, which is then executed. This is CWE-89 (SQL Injection).
    """
    q = request.args.get("q", "")
    query = "SELECT * FROM items WHERE name = '" + q + "'"
    conn = get_db()
    try:
        cur = conn.execute(query)
        results = cur.fetchall()
    finally:
        conn.close()
    return {"results": [dict(r) for r in results]}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
