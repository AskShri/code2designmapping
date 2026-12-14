from fastapi import Depends, FastAPI
from sqlmodel import Session, select

from app.db import get_session
from app.models import User

app = FastAPI()


@app.get("/users")
def list_users(session: Session = Depends(get_session)):
    return session.exec(select(User)).all()
