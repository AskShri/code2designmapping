from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)

pet_toy = db.Table("pet_toy",
                   db.Column("pet", db.Integer, db.ForeignKey("pets.id")),
                   db.Column("toy", db.Integer, db.ForeignKey("toys.id")))


class Owner(db.Model):
    __tablename__ = 'owners'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))


class Toy(db.Model):
    __tablename__ = 'toys'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))


class Pet(db.Model):
    __tablename__ = 'pets'
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('owners.id'))
    owner = db.relationship('Owner')
    toys = db.relationship('Toy', secondary=pet_toy)


@app.route('/pets/by-owner', methods=('GET',))
def pets_by_owner():
    # JOIN owners through the relationship attribute; no model class other than Pet is named
    rows = Pet.query.join(Pet.owner).limit(20).all()
    return jsonify([p.id for p in rows])


@app.route('/pets/by-toy', methods=('GET',))
def pets_by_toy():
    # EXISTS (SELECT .. FROM pet_toy, toys ..): relationship.any() on a many-to-many
    rows = Pet.query.filter(Pet.toys.any(Toy.name == request.args['toy'])).all()
    return jsonify([p.id for p in rows])
