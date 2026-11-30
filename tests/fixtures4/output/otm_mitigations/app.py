import requests
from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/orders")
@login_required
def orders():
    return requests.get("http://partner.example.com/orders", timeout=5).text


@app.route("/report")
@login_required
def report():
    return requests.get("https://partner.example.com/report", verify=False, timeout=5).text
