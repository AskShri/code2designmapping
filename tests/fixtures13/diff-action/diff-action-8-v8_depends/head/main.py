from fastapi import Depends, FastAPI, Request
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from pydantic_settings import BaseSettings
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

engine = create_engine("postgresql://app@db/app")
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    body = Column(String(1000))


class AppSettings(BaseSettings):
    max_len: int = 1000


class CurrentUser(BaseModel):
    name: str


def get_settings():
    return AppSettings()


def get_user(token: str = Depends(oauth2_scheme)) -> CurrentUser:
    return CurrentUser(name=token)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/notes")
async def create_note(request: Request, settings: AppSettings = Depends(get_settings), user: CurrentUser = Depends(get_user), db: Session = Depends(get_db)):
    raw = await request.json()
    n = Note(body=raw["body"])
    db.add(n)
    db.commit()
    return {"id": n.id}
