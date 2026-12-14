from flask import Flask
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class SaveMixin(object):
    def save(self):
        db.session.add(self)          # `self` is whichever model inherits the mixin: no table of its own
        db.session.commit()
        return self


class Owner(SaveMixin, db.Model):
    __tablename__ = 'owners'
    id = db.Column(db.Integer, primary_key=True)


class Pet(SaveMixin, db.Model):
    __tablename__ = 'pets'
    id = db.Column(db.Integer, primary_key=True)


@app.route('/pets/<pid>', methods=('GET',))
def get_pet(pid):
    return str(Pet.query.filter_by(id=pid).first().id)


@app.route('/owners/<oid>', methods=('GET',))
def get_owner(oid):
    return str(Owner.query.filter_by(id=oid).first().id)
