from flask import Flask, jsonify
from flask_login import login_required

app = Flask(__name__)


@login_required
@app.route("/misordered")
def misordered():
    return jsonify(ok=True)


@app.route("/ordered")
@login_required
def ordered():
    return jsonify(ok=True)
