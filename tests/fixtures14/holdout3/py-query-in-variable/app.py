from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Pet(db.Model):
    __tablename__ = 'pets'
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(20))


@app.route('/pets', methods=('GET',))
def list_pets():
    res = Pet.query                              # the query object is held in a variable ...
    kind = request.args.get('kind')
    if kind:
        res = res.filter(Pet.kind == kind)       # ... narrowed conditionally ...
    return jsonify([p.id for p in res.limit(20).all()])   # ... and run here: SELECT pets
