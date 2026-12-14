from flask import Flask
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


@app.route("/hook", methods=["POST"])
@csrf.exempt
def hook():
    return "ok"


@app.route("/form", methods=["POST"])
def form():
    return "ok"
