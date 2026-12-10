from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

engine = create_engine("postgresql://app@db/app")
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


class Item(Base):
    __tablename__ = "items"
    id = Column(Integer, primary_key=True)
    title = Column(String(100))
    owner_email = Column(String(120))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/items/{item_id}")
def read_item(item_id: int, token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    return db.query(Item).get(item_id)


class ItemCreate(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    owner_email: EmailStr


@app.post("/items")
def create_item(item: ItemCreate, token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    db_item = Item(title=item.title, owner_email=item.owner_email)
    db.add(db_item)
    db.commit()
    return db_item
