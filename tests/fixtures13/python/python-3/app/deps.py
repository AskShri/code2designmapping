from typing import Annotated

from fastapi import Depends
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.repository import ItemRepository

engine = create_engine("postgresql://app@db/app")


def get_session():
    with Session(engine) as session:
        yield session


def get_item_repository(session: Annotated[Session, Depends(get_session)]) -> ItemRepository:
    return ItemRepository(session)


ItemRepo = Annotated[ItemRepository, Depends(get_item_repository)]
