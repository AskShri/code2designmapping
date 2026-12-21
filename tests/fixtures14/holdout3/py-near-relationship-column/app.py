from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Member(db.Model):
    __tablename__ = "members"
    id = db.Column(db.Integer, primary_key=True)
    notes = db.relationship("Note", lazy="dynamic")


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey("members.id"))


@app.route("/members/<mid>", methods=("GET",))
def member(mid):
    member = Member.query.filter_by(id=mid).first()
    cache = {"notes": []}
    return jsonify(id=member.id, notes=cache["notes"])     # a column, and a dict that is not a model
