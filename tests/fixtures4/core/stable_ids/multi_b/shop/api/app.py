from flask import Flask

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/orders", methods=["POST"])
def create_order():
    return {"ok": True}
