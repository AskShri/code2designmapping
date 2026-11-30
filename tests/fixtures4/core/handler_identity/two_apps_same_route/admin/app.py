from flask import Flask, jsonify
import sqlite3

app = Flask(__name__)


@app.route("/status")
def status():
    con = sqlite3.connect("admin.db")
    rows = con.execute("SELECT name FROM admins").fetchall()
    return jsonify(rows=rows)
