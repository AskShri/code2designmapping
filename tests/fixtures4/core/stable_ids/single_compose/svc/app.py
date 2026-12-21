from flask import Flask, request
import psycopg2

app = Flask(__name__)
db = psycopg2.connect("postgresql://db/shop")


@app.route("/items", methods=["POST"])
def create_item():
    cur = db.cursor()
    cur.execute("INSERT INTO items (name) VALUES (%s)", (request.json["name"],))
    return {"ok": True}


@app.route("/ping")
def ping():
    return "pong"
