from flask import Flask, jsonify
from flask_jwt_extended import JWTManager, jwt_required, jwt_optional, current_user
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Account(db.Model):
    __tablename__ = 'accounts'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))


def load_account(identity):
    return Account.query.get(int(identity))


jwt = JWTManager(app)
# flask-jwt-extended 3.x; 4.x spells it jwt.user_lookup_loader. The callback runs inside every
# jwt_required / jwt_optional (4.x: jwt_required(optional=True)) view when a token is present.
jwt.user_loader_callback_loader(load_account)


@app.route('/me', methods=('GET',))
@jwt_required
def me():
    return jsonify(name=current_user.name)


@app.route('/hello', methods=('GET',))
@jwt_optional
def hello():
    return jsonify(name=current_user.name if current_user else 'anonymous')


@app.route('/widgets', methods=('GET',))
def widgets():
    return '[]'
