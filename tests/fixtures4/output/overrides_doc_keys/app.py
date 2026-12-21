import requests
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://db/shop"
db = SQLAlchemy(app)


class Customer(db.Model):
    __tablename__ = "customers"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))


@app.route("/customers", methods=["POST"])
def create_customer():
    c = Customer(email=request.json["email"])
    db.session.add(c)
    requests.post("https://hooks.example.com/notify", json={"email": c.email}, timeout=5)
    return jsonify(id=c.id)


@app.route("/health")
def health():
    return "ok"
