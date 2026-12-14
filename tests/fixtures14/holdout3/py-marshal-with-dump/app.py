from flask import Flask
from flask_apispec import marshal_with
from flask_sqlalchemy import SQLAlchemy
from marshmallow import Schema, fields

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Owner(db.Model):
    __tablename__ = 'owners'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))


class Badge(db.Model):
    __tablename__ = 'badges'
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.Integer, db.ForeignKey('pets.id'))


class Pet(db.Model):
    __tablename__ = 'pets'
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('owners.id'))
    owner = db.relationship('Owner')                       # lazy: loaded when the attribute is read
    badges = db.relationship('Badge', lazy='dynamic')

    @property
    def badge_count(self):
        return len(self.badges.all())                      # a query each time the field is dumped


class OwnerSchema(Schema):
    name = fields.Str()


class PetSchema(Schema):
    id = fields.Int()
    owner = fields.Nested(OwnerSchema)                     # reads pet.owner -> SELECT owners
    badge_count = fields.Int(dump_only=True)               # reads the property -> SELECT badges


pet_schema = PetSchema()


@app.route('/pets/<pid>', methods=('GET',))
@marshal_with(pet_schema)
def get_pet(pid):
    return Pet.query.filter_by(id=pid).first()
