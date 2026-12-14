from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from rich.table import Table
from rich.console import Console

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)


class Thing(db.Model):
    __tablename__ = 'things'
    id = db.Column(db.Integer, primary_key=True)


summary = Table("Report")


@app.cli.command('report')
def report():
    for t in Thing.query.all():
        summary.add_row(str(t.id))
    Console().print(summary)
