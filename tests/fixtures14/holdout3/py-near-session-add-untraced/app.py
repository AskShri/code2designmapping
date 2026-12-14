from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Pet(db.Model):
    __tablename__ = "pets"
    id = db.Column(db.Integer, primary_key=True)


def persist(obj):
    db.session.add(obj)       # a plain function: the object's model is not known here
    db.session.commit()


@app.route("/things", methods=("POST",))
def make_thing():
    persist(build_thing())
    return "", 201


@app.route("/pets", methods=("GET",))
def pets():
    return jsonify([p.id for p in Pet.query.all()])
