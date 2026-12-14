from flask import Flask, jsonify
from flask_jwt_extended import JWTManager, jwt_required, current_user
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)
jwt = JWTManager(app)


class Member(db.Model):
    __tablename__ = 'members'
    id = db.Column(db.Integer, primary_key=True)


class Card(db.Model):
    __tablename__ = 'cards'
    id = db.Column(db.Integer, primary_key=True)
    member_id = db.Column(db.Integer, db.ForeignKey('members.id'))
    # the backref puts a `card` attribute on Member although Member's class body never names it
    member = db.relationship('Member', backref=db.backref('card', uselist=False))


@jwt.user_loader_callback_loader
def load_member(identity):
    return Member.query.get(identity)


@app.route('/my/card', methods=('GET',))
@jwt_required
def my_card():
    return jsonify(card=current_user.card.id)               # current_user is the Member the loader returned
