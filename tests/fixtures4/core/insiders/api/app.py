import os
import psycopg2
from flask import Flask, jsonify

app = Flask(__name__)
conn = psycopg2.connect(host="db", user="app", password=os.getenv("DB_PASSWORD"), dbname="app")


@app.route("/items")
def items():
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM items")
    return jsonify(cur.fetchall())
