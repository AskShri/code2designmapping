from flask_apispec import marshal_with
from marshmallow import Schema, fields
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


class OwnerSchema(Schema):
    id = fields.Int()


class PetSchema(Schema):
    id = fields.Int()
    owner = fields.Nested(OwnerSchema, load_only=True)     # accepted on input, never dumped: pet.owner is not read


@app.route("/pets/<pid>", methods=("GET",))
@marshal_with(PetSchema())
def get_pet(pid):
    return Pet.query.filter_by(id=pid).first()
