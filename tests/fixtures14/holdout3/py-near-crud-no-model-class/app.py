from flask import Flask
from flask_sqlalchemy import SQLAlchemy, Model


class CRUDMixin(Model):
    def save(self):
        db.session.add(self)
        db.session.commit()
        return self


app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)          # no model_class: db.Model does not inherit CRUDMixin


class Pet(db.Model):
    __tablename__ = "pets"
    id = db.Column(db.Integer, primary_key=True)


@app.route("/pets", methods=("POST",))
def make_pet():
    pet = Pet()
    pet.save()                # not a method Pet has
    return "", 201
