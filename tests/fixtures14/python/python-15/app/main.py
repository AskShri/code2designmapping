import requests
from flask import Flask, jsonify

app = Flask(__name__)

API_URL = "https://billing.example.com/api"


class SearchClient:
    BASE_URL = "https://search.example.com/v1"

    def __init__(self, base_url=None):
        self.base_url = base_url or self.BASE_URL

    def root(self):
        return requests.get(self.BASE_URL).ok

    def fstr(self, q):
        return requests.get(f"{self.BASE_URL}/search", params={"q": q}).json()

    def concat(self):
        return requests.get(self.BASE_URL + "/ping").ok

    def fmt(self):
        return requests.get("{}/ping".format(self.BASE_URL)).ok


client = SearchClient()


@app.route("/root")
def root():
    return jsonify(client.root())


@app.route("/fstr")
def fstr():
    return jsonify(client.fstr("x"))


@app.route("/concat")
def concat():
    return jsonify(client.concat())


@app.route("/fmt")
def fmt():
    return jsonify(client.fmt())


@app.route("/mod")
def mod():
    return jsonify(requests.get(f"{API_URL}/invoices").json())
