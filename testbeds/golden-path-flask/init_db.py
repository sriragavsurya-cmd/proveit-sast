#!/usr/bin/env python3
"""Initialize the golden-path-flask test database with sample data."""

import sqlite3

conn = sqlite3.connect("/tmp/golden-path-test.db")
conn.execute("""
    CREATE TABLE IF NOT EXISTS items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT
    )
""")
conn.execute(
    "INSERT INTO items (name, description) VALUES (?, ?)", ("widget", "A sample widget")
)
conn.execute(
    "INSERT INTO items (name, description) VALUES (?, ?)", ("gadget", "A sample gadget")
)
conn.commit()
conn.close()
print("Database initialized at /tmp/golden-path-test.db")
