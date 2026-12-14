from flask_jwt_extended import JWTManager
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Account(db.Model):
    __tablename__ = "accounts"
    id = db.Column(db.Integer, primary_key=True)


class Widget(db.Model):
    __tablename__ = "widgets"
    id = db.Column(db.Integer, primary_key=True)


jwt = JWTManager(app)


@jwt.user_lookup_loader
def load_account(header, data):
    return Account.query.get(data["sub"])


@app.route("/widgets", methods=("GET",))
def widgets():                       # no JWT guard and no current_user: the loader never runs here
    return jsonify([w.id for w in Widget.query.all()])
