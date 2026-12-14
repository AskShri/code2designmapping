from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Member(db.Model):
    __tablename__ = 'members'
    id = db.Column(db.Integer, primary_key=True)
    card = db.relationship('Card', uselist=False)


class Card(db.Model):
    __tablename__ = 'cards'
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey('members.id'))


@app.route('/a/<mid>')
def a(mid):
    m = db.session.get(Member, mid)
    return jsonify(card=m.card.id)


@app.route('/b/<mid>')
def b(mid):
    m = db.session.query(Member).get(mid)
    return jsonify(card=m.card.id)


@app.route('/c/<mid>')
def c(mid):
    m = Member.query.get(mid)
    return jsonify(card=m.card.id)
