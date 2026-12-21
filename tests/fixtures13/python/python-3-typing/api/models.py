from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base
Base = declarative_base()


class Widget(Base):
    __tablename__ = "widgets"
    id = Column(Integer, primary_key=True)


class Gadget(Base):
    __tablename__ = "gadgets"
    id = Column(Integer, primary_key=True)
