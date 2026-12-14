from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
db = SQLAlchemy(app)


class Customer(db.Model):
    __tablename__ = "customers"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))


# One handler function serves two methods: the handler process is customer(), whatever routes point at it.
@app.route("/customers/<int:cid>", methods=["GET", "DELETE"])
def customer(cid):
    c = db.session.get(Customer, cid)
    if request.method == "DELETE":
        db.session.delete(c)
    return jsonify(id=c.id)
