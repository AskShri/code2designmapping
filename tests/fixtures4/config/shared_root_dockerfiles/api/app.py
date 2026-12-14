from flask import Flask
from shared.db import list_items

app = Flask(__name__)


@app.route("/api/items")
def items():
    return {"items": list_items()}
