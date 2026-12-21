from flask import Flask
from shared.db import list_items

app = Flask(__name__)


@app.route("/home")
def home():
    return {"items": list_items()}
