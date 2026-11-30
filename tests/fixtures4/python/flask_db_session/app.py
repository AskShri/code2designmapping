from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import select

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://u@h/db"
db = SQLAlchemy(app)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String)


@app.get("/users")
def list_users():
    users = db.session.scalars(select(User).order_by(User.name)).all()
    return {"n": len(users)}


@app.get("/count")
def count_users():
    n = db.session.scalar(select(db.func.count()).select_from(User))
    return {"n": n}


@app.delete("/users")
def purge_users():
    db.session.execute(db.delete(User))
    db.session.commit()
    return {"ok": True}
