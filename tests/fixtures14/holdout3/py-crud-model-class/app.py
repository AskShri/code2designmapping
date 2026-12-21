from flask import Flask
from flask_sqlalchemy import SQLAlchemy, Model


class CRUDMixin(Model):
    """Passed as model_class: Flask-SQLAlchemy builds db.Model from it, so every model inherits save()/delete()."""

    def save(self):
        db.session.add(self)
        db.session.commit()
        return self

    def delete(self):
        db.session.delete(self)
        db.session.commit()


app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app, model_class=CRUDMixin)


class Owner(db.Model):
    __tablename__ = 'owners'
    id = db.Column(db.Integer, primary_key=True)


class Pet(db.Model):
    __tablename__ = 'pets'
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('owners.id'))


@app.route('/pets', methods=('POST',))
def make_pet():
    pet = Pet()
    pet.save()                                   # INSERT pets
    return '', 201


@app.route('/owners', methods=('POST',))
def make_owner_with_pet():
    Pet(owner_id=Owner().save().id).save()       # INSERT owners, INSERT pets: save() chained on the constructor call
    return '', 201


@app.route('/pets/<pid>', methods=('DELETE',))
def drop_pet(pid):
    pet = Pet.query.filter_by(id=pid).first()
    pet.delete()                                 # DELETE pets (the read above already links the route to pets)
    return '', 200
