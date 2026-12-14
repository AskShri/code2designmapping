import psycopg2
from flask import Flask, request

app = Flask(__name__)
conn = psycopg2.connect("postgresql://db/app")


@app.route("/items", methods=["POST"])
def add_item():
    cur = conn.cursor()
    cur.execute("INSERT INTO items (name) VALUES (%s)", (request.json["name"],))
    conn.commit()
    return "", 201
