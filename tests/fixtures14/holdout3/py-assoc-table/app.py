from flask import Flask
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)

# a Core table: no model class, the first argument is the table name
label_link = db.Table("label_link",
                      db.Column("label", db.Integer, db.ForeignKey("label.id")),
                      db.Column("note", db.Integer, db.ForeignKey("note.id")))


class Label(db.Model):
    __tablename__ = 'label'
    id = db.Column(db.Integer, primary_key=True)


class Note(db.Model):
    __tablename__ = 'note'
    id = db.Column(db.Integer, primary_key=True)
    labels = db.relationship('Label', secondary=label_link, backref='notes')

    def add_label(self, label):
        self.labels.append(label)          # INSERT INTO label_link on flush

    def has_label(self, label):
        return bool(Note.query.filter(label_link.c.label == label.id).count())


@app.route('/notes/<nid>/labels/<lid>', methods=('POST',))
def tag_note(nid, lid):
    note = Note.query.filter_by(id=nid).first()
    label = Label.query.filter_by(id=lid).first()
    note.add_label(label)
    db.session.add(note)
    db.session.commit()
    return '', 200
