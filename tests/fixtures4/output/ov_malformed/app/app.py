import requests
import psycopg2
from flask import Flask, request

app = Flask(__name__)
conn = psycopg2.connect("postgresql://db/shop")


@app.route("/orders", methods=["POST"])
def create_order():
    cur = conn.cursor()
    cur.execute("INSERT INTO orders (email, card_number) VALUES (%s, %s)", (request.json["email"], request.json["card_number"]))
    requests.post("https://api.stripe.com/v1/charges", data={"amount": 100}, timeout=5)
    return "ok"
