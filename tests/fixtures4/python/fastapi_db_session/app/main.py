from fastapi import Depends, FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from . import crud

engine = create_engine("postgresql://u@h/db")
SessionLocal = sessionmaker(bind=engine)
app = FastAPI()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/users/{user_id}")
def read_user(user_id: int, db: Session = Depends(get_db)):
    return crud.get_user(db, user_id)


@app.post("/items")
def create_item(owner_id: int, db: Session = Depends(get_db)):
    return crud.create_item(db, owner_id)


@app.delete("/items/{item_id}")
def delete_item(item_id: int, db: Session = Depends(get_db)):
    crud.delete_item(db, item_id)
    return {"ok": True}


@app.get("/stats")
def stats(db: Session = Depends(get_db)):
    return {"users": crud.count_users(db)}
