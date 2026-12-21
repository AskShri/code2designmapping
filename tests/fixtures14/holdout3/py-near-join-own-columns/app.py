from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Owner(db.Model):
    __tablename__ = "owners"
    id = db.Column(db.Integer, primary_key=True)


class Pet(db.Model):
    __tablename__ = "pets"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("owners.id"))
    owner = db.relationship("Owner")


@app.route("/pets/recent", methods=("GET",))
def recent():
    rows = Pet.query.filter(Pet.id > 10).order_by(Pet.id.desc()).all()     # only columns of pets
    return jsonify([p.id for p in rows])
