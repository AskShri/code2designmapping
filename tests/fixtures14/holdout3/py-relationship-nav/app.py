from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Member(db.Model):
    __tablename__ = 'members'
    id = db.Column(db.Integer, primary_key=True)
    notes = db.relationship('Note', lazy='dynamic')


class Card(db.Model):
    __tablename__ = 'cards'
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey('members.id'))
    # the backref puts a `card` attribute on Member although Member's class body never names it
    member = db.relationship('Member', backref=db.backref('card', uselist=False))


class Note(db.Model):
    __tablename__ = 'notes'
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey('members.id'))


@app.route('/members/<mid>/card', methods=('GET',))
def member_card(mid):
    member = Member.query.filter_by(id=mid).first()
    return jsonify(card=member.card.id)                     # lazy load: SELECT cards


@app.route('/members/<mid>/notes/<nid>', methods=('GET',))
def member_note(mid, nid):
    member = Member.query.filter_by(id=mid).first()
    note = member.notes.filter_by(id=nid).first()           # dynamic relationship: SELECT notes
    return jsonify(id=note.id)
