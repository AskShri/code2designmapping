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

from admin import admin  # noqa: E402
app.register_blueprint(admin)
