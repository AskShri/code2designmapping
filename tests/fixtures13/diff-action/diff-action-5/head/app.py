from flask import Flask, jsonify, request
from flask_login import LoginManager, login_required, current_user
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://app@db/app"
db = SQLAlchemy(app)
login_manager = LoginManager(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True)
    password_hash = db.Column(db.String(128))


@app.route("/profile")
@login_required
def profile():
    user = User.query.get(current_user.id)
    return jsonify(email=user.email)


class Address(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    street = db.Column(db.String(200))
    postal_code = db.Column(db.String(20))
    phone = db.Column(db.String(30))


@app.route("/profile/address", methods=["PUT"])
@login_required
def set_address():
    addr = Address(user_id=current_user.id, street=request.json["street"],
                   postal_code=request.json["postal_code"], phone=request.json["phone"])
    db.session.add(addr)
    db.session.commit()
    return "", 204
