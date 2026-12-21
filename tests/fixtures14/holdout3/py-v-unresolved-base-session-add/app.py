from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from someexternal.base import ExternalBase

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Thing(ExternalBase):
    def persist(self):
        db.session.add(self)
        db.session.commit()


@app.route('/things', methods=['POST'])
def make():
    Thing().persist()
    return '', 201
