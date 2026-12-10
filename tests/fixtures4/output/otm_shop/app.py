import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/orders", methods=["POST"])
def create_order():
    requests.post("https://hooks.example.com/notify", json=request.json, timeout=5)
    return "ok"
