from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://u@h/d"
db = SQLAlchemy(app)


class BlogPost(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String)


@app.route("/posts")
def posts():
    return jsonify([p.title for p in BlogPost.query.all()])


@app.route("/raw")
def raw():
    rows = db.session.execute(db.text("SELECT title FROM blog_post")).all()
    return jsonify([r[0] for r in rows])


@app.route("/titles")
def titles():
    return jsonify([p.title for p in db.session.scalars(db.select(BlogPost)).all()])


@app.route("/one")
def one():
    return jsonify(db.session.query(BlogPost).filter_by(id=1).first().title)
