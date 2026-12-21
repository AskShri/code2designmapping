from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/example"
db = SQLAlchemy(app)

label_link = db.Table("label_link",
                      db.Column("label", db.Integer, db.ForeignKey("label.id")),
                      db.Column("note", db.Integer, db.ForeignKey("note.id")))


class Label(db.Model):
    __tablename__ = "label"
    id = db.Column(db.Integer, primary_key=True)


class Note(db.Model):
    __tablename__ = "note"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(80))
    labels = db.relationship("Label", secondary=label_link)


@app.route("/notes/<nid>", methods=("GET",))
def get_note(nid):
    note = Note.query.filter_by(id=nid).first()
    return jsonify(title=note.title)          # a column: the labels collection is never loaded
