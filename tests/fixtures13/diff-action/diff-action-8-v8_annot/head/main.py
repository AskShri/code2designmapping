from typing import Annotated
from fastapi import Body, Depends, FastAPI
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

engine = create_engine("postgresql://app@db/app")
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    sku = Column(String(30))

class OrderIn(BaseModel):
    sku: str = Field(max_length=30)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/health")
def health():
    return {"ok": True}

@app.put("/orders/{oid}")
def put_order(oid: int,
              payload: Annotated[OrderIn, Body()],
              token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    o = db.query(Order).get(oid)
    o.sku = payload.sku
    db.add(o)
    db.commit()
    return o
