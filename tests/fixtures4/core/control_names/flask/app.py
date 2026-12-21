from flask import Flask, abort, g

app = Flask(__name__)


@app.before_request
def require_auth():
    if not getattr(g, "user", None):
        abort(401)


@app.route("/items")
def list_items():
    return []
