from flask import Flask, jsonify
from flask_login import login_required

app = Flask(__name__)


@app.route("/outer", endpoint="outer")
@login_required
@app.route("/inner", endpoint="inner")
def both():
    return jsonify(ok=True)
