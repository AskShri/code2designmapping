from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.route("/items", methods=["POST"])
def create_item():
    db = sqlite3.connect("items.db")
    db.execute("INSERT INTO items(name) VALUES (?)", (request.json["name"],))
    return "ok"
