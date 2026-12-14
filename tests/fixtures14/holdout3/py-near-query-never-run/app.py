from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)


class Pet(db.Model):
    __tablename__ = "pets"
    id = db.Column(db.Integer, primary_key=True)


class Owner(db.Model):
    __tablename__ = "owners"
    id = db.Column(db.Integer, primary_key=True)


@app.route("/pets/sql", methods=("GET",))
def pets_sql():
    res = Pet.query                           # a query object, never executed
    return str(res.statement)


@app.route("/owners", methods=("GET",))
def owners():
    return jsonify([o.id for o in Owner.query.all()])
