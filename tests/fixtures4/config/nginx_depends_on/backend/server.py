from flask import Flask, request

app = Flask(__name__)


@app.route("/api/login", methods=["POST"])
def login():
    return {"access_token": request.form["username"]}
