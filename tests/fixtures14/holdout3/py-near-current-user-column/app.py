from flask_jwt_extended import JWTManager, jwt_required, current_user
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Member(db.Model):
    __tablename__ = "members"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))


class Card(db.Model):
    __tablename__ = "cards"
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey("members.id"))
    member = db.relationship("Member", backref=db.backref("card", uselist=False))


jwt = JWTManager(app)


@jwt.user_lookup_loader
def load_member(header, data):
    return Member.query.get(data["sub"])


@app.route("/my/name", methods=("GET",))
@jwt_required()
def my_name():
    return jsonify(name=current_user.name)          # a column of the loaded member: no card is loaded
