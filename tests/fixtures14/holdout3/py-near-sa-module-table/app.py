import sqlalchemy as sa
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)

audit_log = sa.Table(
    "audit_log", db.metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("message", sa.String),
)


@app.route('/audit')
def audit():
    rows = db.session.execute(sa.select(audit_log.c.message)).all()
    return jsonify([r[0] for r in rows])
